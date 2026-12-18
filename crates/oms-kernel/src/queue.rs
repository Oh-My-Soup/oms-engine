use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::std_specs::cmp::PartialEqSpecImpl;

use crate::ids::{
    ConnectionEpoch, Digest256, KernelError, QueueItemId, QueueItemIdAllocator,
};
use crate::invariants::KernelMachine;

verus! {

/// Classification of an item in the steering/follow-up queue.
#[derive(Debug, Clone, Copy)]
pub enum QueueKind {
    /// Live steering input injected into an active provider continuation.
    Steering,
    /// Follow-up turn queued for delivery after the current turn.
    FollowUp,
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for QueueKind {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for QueueKind {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (QueueKind::Steering, QueueKind::Steering) => true,
            (QueueKind::FollowUp, QueueKind::FollowUp) => true,
            _ => false,
        }
    }
}

impl Eq for QueueKind {}

/// Exact RFC-0001 v5 queue item ownership lifecycle:
/// `Queued -> Claimed -> Submitted -> {Accepted | Rejected | Uncertain} -> {Recorded | Restored}`
/// (with `Restored -> Claimed` when resuming FIFO after continuation reset / freeze resolution).
#[derive(Debug, Clone, Copy)]
pub enum QueueItemState {
    Queued,
    Claimed,
    Submitted,
    Accepted,
    Rejected,
    Uncertain,
    Recorded,
    Restored,
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for QueueItemState {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for QueueItemState {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (QueueItemState::Queued, QueueItemState::Queued) => true,
            (QueueItemState::Claimed, QueueItemState::Claimed) => true,
            (QueueItemState::Submitted, QueueItemState::Submitted) => true,
            (QueueItemState::Accepted, QueueItemState::Accepted) => true,
            (QueueItemState::Rejected, QueueItemState::Rejected) => true,
            (QueueItemState::Uncertain, QueueItemState::Uncertain) => true,
            (QueueItemState::Recorded, QueueItemState::Recorded) => true,
            (QueueItemState::Restored, QueueItemState::Restored) => true,
            _ => false,
        }
    }
}

impl Eq for QueueItemState {}

pub open spec fn is_in_flight_state(s: QueueItemState) -> bool {
    matches!(
        s,
        QueueItemState::Claimed
            | QueueItemState::Submitted
            | QueueItemState::Accepted
            | QueueItemState::Rejected
            | QueueItemState::Uncertain
    )
}

/// Live-steering continuation validity tracked alongside the queue.
#[derive(Debug, Clone, Copy)]
pub enum ContinuationStatus {
    /// No active live-steering continuation; canonical full-history replay mode.
    None,
    /// Live-steering continuation is valid for `epoch`.
    Valid { epoch: ConnectionEpoch },
    /// Live-steering continuation for `epoch` was invalidated (e.g., on `Uncertain` ack).
    Invalidated { epoch: ConnectionEpoch },
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for ContinuationStatus {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for ContinuationStatus {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (ContinuationStatus::None, ContinuationStatus::None) => true,
            (
                ContinuationStatus::Valid { epoch: a },
                ContinuationStatus::Valid { epoch: b },
            ) => a == b,
            (
                ContinuationStatus::Invalidated { epoch: a },
                ContinuationStatus::Invalidated { epoch: b },
            ) => a == b,
            _ => false,
        }
    }
}

impl Eq for ContinuationStatus {}

/// Single owned record inside `SteeringQueue`.
#[derive(Debug, Clone, Copy)]
pub struct QueueItem {
    pub id: QueueItemId,
    pub seq_no: u64,
    pub kind: QueueKind,
    pub payload_digest: Digest256,
    pub state: QueueItemState,
    pub submitted_epoch: Option<ConnectionEpoch>,
}

/// Verified steering/follow-up queue ownership state machine.
///
/// Guarantees:
/// 1. **Ownership preservation & zero loss**: Every enqueued item occupies a permanent unique slot
///    in `items` (`items.len()` never shrinks; `id`, `seq_no`, `kind`, `payload_digest` are immutable).
/// 2. **Zero duplication**: `id` and `seq_no` are strictly increasing across `items`.
/// 3. **Exclusive active ownership**: At most one item (`active_idx`) is in-flight
///    (`Claimed | Submitted | Accepted | Rejected | Uncertain`).
/// 4. **Live-steering continuation invalidation**: Transitioning a live-steering item to `Uncertain`
///    immediately invalidates the affected continuation epoch, rejecting further submissions against it.
/// 5. **FIFO monotonicity freeze**: Once any item is deferred/restored (`Restored`), `fifo_frozen`
///    holds and blocks claiming any later `Queued` item until all earlier `Restored` items are
///    reclaimed and completed in FIFO order.
#[derive(Clone)]
pub struct SteeringQueue {
    items: Vec<QueueItem>,
    id_alloc: QueueItemIdAllocator,
    active_idx: Option<usize>,
    first_deferred_idx: Option<usize>,
    continuation: ContinuationStatus,
}

impl SteeringQueue {
    pub closed spec fn items_view(&self) -> Seq<QueueItem> {
        self.items@
    }

    pub closed spec fn active_idx_spec(&self) -> Option<usize> {
        self.active_idx
    }

    pub closed spec fn first_deferred_idx_spec(&self) -> Option<usize> {
        self.first_deferred_idx
    }

    pub open spec fn fifo_frozen_spec(&self) -> bool {
        self.first_deferred_idx_spec().is_some()
    }

    pub closed spec fn continuation_spec(&self) -> ContinuationStatus {
        self.continuation
    }

    pub closed spec fn id_alloc_wf(&self) -> bool {
        self.id_alloc.well_formed()
    }

    pub closed spec fn id_alloc_next_raw(&self) -> u64 {
        self.id_alloc.next_raw()
    }

    pub open spec fn is_continuation_valid_for(&self, ep: ConnectionEpoch) -> bool {
        self.continuation_spec() == (ContinuationStatus::Valid { epoch: ep })
    }

    pub open spec fn well_formed(&self) -> bool {
        &&& self.id_alloc_wf()
        // Monotonic non-wrapping sequence numbers & strictly increasing unique IDs.
        &&& self.items_view().len() <= u64::MAX
        &&& forall|i: int| 0 <= i < self.items_view().len() ==> {
            let it = #[trigger] self.items_view()[i];
            &&& it.seq_no == i as u64
            &&& it.id.0 < self.id_alloc_next_raw()
        }
        &&& forall|i: int, j: int|
            0 <= i < j < self.items_view().len() ==>
                self.items_view()[i].id.0 < self.items_view()[j].id.0
                && self.items_view()[i].seq_no < self.items_view()[j].seq_no
        // Exclusive single active in-flight ownership.
        &&& match self.active_idx_spec() {
            None => forall|i: int| 0 <= i < self.items_view().len() ==>
                !is_in_flight_state((#[trigger] self.items_view()[i]).state),
            Some(a) => {
                &&& (a as int) < self.items_view().len()
                &&& is_in_flight_state(self.items_view()[a as int].state)
                &&& forall|i: int| 0 <= i < self.items_view().len() && i != (a as int) ==>
                    !is_in_flight_state((#[trigger] self.items_view()[i]).state)
                // Live-steering continuation invalidation invariant on Uncertain:
                &&& (self.items_view()[a as int].state == QueueItemState::Uncertain
                    ==> match self.items_view()[a as int].submitted_epoch {
                        Some(ep) => !self.is_continuation_valid_for(ep)
                            && self.continuation_spec() == (ContinuationStatus::Invalidated { epoch: ep }),
                        None => true,
                    })
            },
        }
        // FIFO freeze tracking: `first_deferred_idx` is the exact minimum index of all `Restored` items.
        &&& match self.first_deferred_idx_spec() {
            None => forall|i: int| 0 <= i < self.items_view().len() ==>
                (#[trigger] self.items_view()[i]).state != QueueItemState::Restored,
            Some(d) => {
                &&& (d as int) < self.items_view().len()
                &&& self.items_view()[d as int].state == QueueItemState::Restored
                &&& forall|i: int| 0 <= i < (d as int) ==>
                    (#[trigger] self.items_view()[i]).state != QueueItemState::Restored
            },
        }
    }

    /// Initializes an empty `SteeringQueue`.
    pub fn new() -> (res: Self)
        ensures
            res.well_formed(),
            res.items_view().len() == 0,
            res.active_idx_spec().is_none(),
            !res.fifo_frozen_spec(),
            res.continuation_spec() == ContinuationStatus::None,
            res.id_alloc_next_raw() == 1,
    {
        SteeringQueue {
            items: Vec::new(),
            id_alloc: QueueItemIdAllocator::starting_at_one(),
            active_idx: None,
            first_deferred_idx: None,
            continuation: ContinuationStatus::None,
        }
    }

    pub fn len(&self) -> (res: usize)
        ensures
            res == self.items_view().len(),
    {
        self.items.len()
    }

    pub fn is_empty(&self) -> (res: bool)
        ensures
            res == (self.items_view().len() == 0),
    {
        self.items.len() == 0
    }

    pub fn is_fifo_frozen(&self) -> (res: bool)
        ensures
            res == self.fifo_frozen_spec(),
    {
        self.first_deferred_idx.is_some()
    }

    pub fn active_idx(&self) -> (res: Option<usize>)
        ensures
            res == self.active_idx_spec(),
    {
        self.active_idx
    }

    pub fn continuation_status(&self) -> (res: ContinuationStatus)
        ensures
            res == self.continuation_spec(),
    {
        self.continuation
    }

    pub fn items(&self) -> (res: &[QueueItem])
        ensures
            res@ == self.items_view(),
    {
        self.items.as_slice()
    }

    /// Establishes a fresh live-steering continuation epoch.
    ///
    /// Refuses to re-establish an invalidated epoch unless `new_epoch` is strictly newer
    /// than the invalidated epoch and no active item is currently `Uncertain` on it.
    pub fn establish_continuation(
        &mut self,
        new_epoch: ConnectionEpoch,
    ) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).items_view() == old(self).items_view(),
            final(self).active_idx_spec() == old(self).active_idx_spec(),
            final(self).first_deferred_idx_spec() == old(self).first_deferred_idx_spec(),
            final(self).id_alloc_next_raw() == old(self).id_alloc_next_raw(),
            (old(self).active_idx_spec().is_none()
                && old(self).continuation_spec() == ContinuationStatus::None) ==> res.is_ok(),
            res.is_ok() ==> final(self).continuation_spec() == (ContinuationStatus::Valid { epoch: new_epoch }),
            res.is_err() ==> final(self).continuation_spec() == old(self).continuation_spec(),
    {
        if let Some(a) = self.active_idx {
            if self.items[a].state == QueueItemState::Uncertain {
                return Err(KernelError::ContinuationInvalidated);
            }
        }
        match self.continuation {
            ContinuationStatus::Invalidated { epoch: old_ep } => {
                if new_epoch.0 <= old_ep.0 {
                    return Err(KernelError::ContinuationInvalidated);
                }
            },
            ContinuationStatus::Valid { epoch: old_ep } => {
                if new_epoch.0 < old_ep.0 {
                    return Err(KernelError::ContinuationInvalidated);
                }
            },
            ContinuationStatus::None => {},
        }
        self.continuation = ContinuationStatus::Valid { epoch: new_epoch };
        Ok(())
    }

    /// Enqueues a new steering or follow-up item in `QueueItemState::Queued`.
    ///
    /// Preserves all existing items and assigns a strictly increasing `QueueItemId` and `seq_no`.
    pub fn enqueue(
        &mut self,
        kind: QueueKind,
        payload_digest: Digest256,
    ) -> (res: Result<usize, KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).active_idx_spec() == old(self).active_idx_spec(),
            final(self).first_deferred_idx_spec() == old(self).first_deferred_idx_spec(),
            final(self).continuation_spec() == old(self).continuation_spec(),
            (old(self).items_view().len() < usize::MAX
                && (old(self).items_view().len() as u64) < u64::MAX
                && old(self).id_alloc_next_raw() < u64::MAX) ==> (
                res.is_ok()
                && final(self).id_alloc_next_raw() == (old(self).id_alloc_next_raw() + 1) as u64
            ),
            res.is_ok() ==> {
                let idx = res.unwrap();
                &&& idx == old(self).items_view().len()
                &&& final(self).items_view().len() == old(self).items_view().len() + 1
                &&& final(self).items_view()[idx as int].state == QueueItemState::Queued
                &&& final(self).items_view()[idx as int].kind == kind
                &&& final(self).items_view()[idx as int].payload_digest == payload_digest
                &&& final(self).items_view()[idx as int].seq_no == idx as u64
                &&& forall|i: int| 0 <= i < old(self).items_view().len() ==>
                    final(self).items_view()[i] == old(self).items_view()[i]
            },
            res.is_err() ==> final(self).items_view() == old(self).items_view(),
    {
        if self.items.len() == usize::MAX {
            return Err(KernelError::IdExhausted);
        }
        let seq_u64 = self.items.len() as u64;
        if seq_u64 == u64::MAX {
            return Err(KernelError::IdExhausted);
        }
        let id = match self.id_alloc.allocate() {
            Ok(id) => id,
            Err(e) => return Err(e),
        };
        let idx = self.items.len();
        let item = QueueItem {
            id,
            seq_no: seq_u64,
            kind,
            payload_digest,
            state: QueueItemState::Queued,
            submitted_epoch: None,
        };
        self.items.push(item);
        Ok(idx)
    }

    /// Helper: finds the next `Restored` item at or after `start`, returning `None` if none remain.
    fn find_next_restored(&self, start: usize) -> (res: Option<usize>)
        requires
            self.well_formed(),
            start <= self.items@.len(),
        ensures
            match res {
                None => forall|i: int| start <= i < self.items@.len() ==>
                    (#[trigger] self.items@[i]).state != QueueItemState::Restored,
                Some(r) => {
                    &&& start <= r < self.items@.len()
                    &&& self.items@[r as int].state == QueueItemState::Restored
                    &&& forall|i: int| start <= i < r ==>
                        (#[trigger] self.items@[i]).state != QueueItemState::Restored
                },
            },
    {
        let mut i: usize = start;
        while i < self.items.len()
            invariant
                start <= i <= self.items@.len(),
                forall|k: int| start <= k < i ==>
                    (#[trigger] self.items@[k]).state != QueueItemState::Restored,
            decreases self.items@.len() - i,
        {
            if self.items[i].state == QueueItemState::Restored {
                return Some(i);
            }
            i = i + 1;
        }
        None
    }

    /// Helper: finds the earliest `Queued` item, if any.
    fn find_first_queued(&self) -> (res: Option<usize>)
        requires
            self.well_formed(),
        ensures
            match res {
                None => forall|i: int| 0 <= i < self.items@.len() ==>
                    (#[trigger] self.items@[i]).state != QueueItemState::Queued,
                Some(q) => {
                    &&& (q as int) < self.items@.len()
                    &&& self.items@[q as int].state == QueueItemState::Queued
                    &&& forall|i: int| 0 <= i < q ==>
                        (#[trigger] self.items@[i]).state != QueueItemState::Queued
                },
            },
    {
        let mut i: usize = 0;
        while i < self.items.len()
            invariant
                0 <= i <= self.items@.len(),
                forall|k: int| 0 <= k < i ==>
                    (#[trigger] self.items@[k]).state != QueueItemState::Queued,
            decreases self.items@.len() - i,
        {
            if self.items[i].state == QueueItemState::Queued {
                return Some(i);
            }
            i = i + 1;
        }
        None
    }

    /// Claims the next item in strict FIFO order (`Queued -> Claimed`).
    ///
    /// - Rejects with `Err(KernelError::FifoOrderFrozen)` if any earlier deferred/restored item
    ///   exists (FIFO monotonicity freeze!).
    /// - Rejects with `Err(KernelError::InvalidStateTransition)` if another item is already active
    ///   or no `Queued` item exists.
    pub fn claim_next_queued(&mut self) -> (res: Result<usize, KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).items_view().len() == old(self).items_view().len(),
            forall|i: int| 0 <= i < old(self).items_view().len() ==> {
                &&& final(self).items_view()[i].id == old(self).items_view()[i].id
                &&& final(self).items_view()[i].seq_no == old(self).items_view()[i].seq_no
                &&& final(self).items_view()[i].kind == old(self).items_view()[i].kind
                &&& final(self).items_view()[i].payload_digest == old(self).items_view()[i].payload_digest
            },
            old(self).fifo_frozen_spec() ==> (
                res == Err::<usize, KernelError>(KernelError::FifoOrderFrozen)
                && final(self).items_view() == old(self).items_view()
                && final(self).active_idx_spec() == old(self).active_idx_spec()
                && final(self).first_deferred_idx_spec() == old(self).first_deferred_idx_spec()
                && final(self).continuation_spec() == old(self).continuation_spec()
            ),
            (!old(self).fifo_frozen_spec()
                && old(self).active_idx_spec().is_none()
                && exists|q: int| 0 <= q < old(self).items_view().len()
                    && (#[trigger] old(self).items_view()[q]).state == QueueItemState::Queued) ==> res.is_ok(),
            res.is_ok() ==> {
                let idx = res.unwrap();
                &&& !old(self).fifo_frozen_spec()
                &&& old(self).active_idx_spec().is_none()
                &&& (idx as int) < final(self).items_view().len()
                &&& old(self).items_view()[idx as int].state == QueueItemState::Queued
                &&& final(self).items_view()[idx as int].state == QueueItemState::Claimed
                &&& final(self).active_idx_spec() == Some(idx)
                &&& final(self).continuation_spec() == old(self).continuation_spec()
                &&& forall|k: int| 0 <= k < (idx as int) ==>
                    old(self).items_view()[k].state != QueueItemState::Queued
                &&& forall|k: int| 0 <= k < old(self).items_view().len() && k != (idx as int) ==>
                    final(self).items_view()[k] == old(self).items_view()[k]
            },
    {
        if self.first_deferred_idx.is_some() {
            return Err(KernelError::FifoOrderFrozen);
        }
        if self.active_idx.is_some() {
            return Err(KernelError::InvalidStateTransition);
        }
        let idx = match self.find_first_queued() {
            Some(q) => q,
            None => return Err(KernelError::InvalidStateTransition),
        };
        let mut item = self.items[idx];
        item.state = QueueItemState::Claimed;
        item.submitted_epoch = None;
        self.items.set(idx, item);
        self.active_idx = Some(idx);
        Ok(idx)
    }

    /// Reclaims the earliest deferred/restored item (`Restored -> Claimed`), respecting FIFO order.
    ///
    /// Automatically unfreezes `fifo_frozen` once no further `Restored` items remain behind it.
    pub fn reclaim_next_restored(&mut self) -> (res: Result<usize, KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).items_view().len() == old(self).items_view().len(),
            forall|i: int| 0 <= i < old(self).items_view().len() ==> {
                &&& final(self).items_view()[i].id == old(self).items_view()[i].id
                &&& final(self).items_view()[i].seq_no == old(self).items_view()[i].seq_no
                &&& final(self).items_view()[i].kind == old(self).items_view()[i].kind
                &&& final(self).items_view()[i].payload_digest == old(self).items_view()[i].payload_digest
            },
            (old(self).active_idx_spec().is_none() && old(self).first_deferred_idx_spec().is_some()) ==> res.is_ok(),
            res.is_ok() ==> {
                let idx = res.unwrap();
                &&& old(self).active_idx_spec().is_none()
                &&& old(self).first_deferred_idx_spec() == Some(idx)
                &&& final(self).active_idx_spec() == Some(idx)
                &&& final(self).items_view()[idx as int].state == QueueItemState::Claimed
            },
    {
        if self.active_idx.is_some() {
            return Err(KernelError::InvalidStateTransition);
        }
        let d = match self.first_deferred_idx {
            Some(d) => d,
            None => return Err(KernelError::InvalidStateTransition),
        };
        let _n = self.items.len();
        assert(d < _n);
        let next_def = self.find_next_restored(d + 1);
        let mut item = self.items[d];
        item.state = QueueItemState::Claimed;
        item.submitted_epoch = None;
        self.items.set(d, item);
        self.active_idx = Some(d);
        self.first_deferred_idx = next_def;
        Ok(d)
    }

    /// `Claimed -> Submitted`: submits the active item, binding optional live-steering `epoch`.
    ///
    /// If `epoch == Some(ep)`, requires `self.continuation == Valid { epoch: ep }`; otherwise
    /// rejects with `Err(KernelError::ContinuationInvalidated)`.
    pub fn submit_active(
        &mut self,
        live_steering_epoch: Option<ConnectionEpoch>,
    ) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).items_view().len() == old(self).items_view().len(),
            final(self).active_idx_spec() == old(self).active_idx_spec(),
            final(self).first_deferred_idx_spec() == old(self).first_deferred_idx_spec(),
            final(self).continuation_spec() == old(self).continuation_spec(),
            forall|i: int| 0 <= i < old(self).items_view().len() ==> {
                &&& final(self).items_view()[i].id == old(self).items_view()[i].id
                &&& final(self).items_view()[i].seq_no == old(self).items_view()[i].seq_no
                &&& final(self).items_view()[i].kind == old(self).items_view()[i].kind
                &&& final(self).items_view()[i].payload_digest == old(self).items_view()[i].payload_digest
            },
            (old(self).active_idx_spec().is_some()
                && old(self).items_view()[old(self).active_idx_spec().unwrap() as int].state == QueueItemState::Claimed
                && match live_steering_epoch {
                    Some(ep) => old(self).is_continuation_valid_for(ep),
                    None => true,
                }) ==> res.is_ok(),
            res.is_ok() ==> {
                let a = old(self).active_idx_spec().unwrap();
                &&& old(self).active_idx_spec().is_some()
                &&& final(self).items_view()[a as int].state == QueueItemState::Submitted
                &&& final(self).items_view()[a as int].submitted_epoch == live_steering_epoch
                &&& forall|k: int| 0 <= k < old(self).items_view().len() && k != (a as int) ==>
                    final(self).items_view()[k] == old(self).items_view()[k]
                &&& match live_steering_epoch {
                    Some(ep) => old(self).is_continuation_valid_for(ep),
                    None => true,
                }
            },
    {
        let a = match self.active_idx {
            Some(a) => a,
            None => return Err(KernelError::QueueItemNotActive),
        };
        if self.items[a].state != QueueItemState::Claimed {
            return Err(KernelError::InvalidStateTransition);
        }
        if let Some(ep) = live_steering_epoch {
            if self.continuation != (ContinuationStatus::Valid { epoch: ep }) {
                return Err(KernelError::ContinuationInvalidated);
            }
        }
        let mut item = self.items[a];
        item.state = QueueItemState::Submitted;
        item.submitted_epoch = live_steering_epoch;
        self.items.set(a, item);
        Ok(())
    }

    /// `Submitted -> Accepted`: provider acknowledged acceptance of the submitted item.
    pub fn accept_active(&mut self) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).items_view().len() == old(self).items_view().len(),
            final(self).active_idx_spec() == old(self).active_idx_spec(),
            final(self).first_deferred_idx_spec() == old(self).first_deferred_idx_spec(),
            final(self).continuation_spec() == old(self).continuation_spec(),
            forall|i: int| 0 <= i < old(self).items_view().len() ==> {
                &&& final(self).items_view()[i].id == old(self).items_view()[i].id
                &&& final(self).items_view()[i].seq_no == old(self).items_view()[i].seq_no
                &&& final(self).items_view()[i].kind == old(self).items_view()[i].kind
                &&& final(self).items_view()[i].payload_digest == old(self).items_view()[i].payload_digest
            },
            (old(self).active_idx_spec().is_some()
                && old(self).items_view()[old(self).active_idx_spec().unwrap() as int].state == QueueItemState::Submitted) ==> res.is_ok(),
            res.is_ok() ==> {
                let a = old(self).active_idx_spec().unwrap();
                &&& old(self).active_idx_spec().is_some()
                &&& final(self).items_view()[a as int].state == QueueItemState::Accepted
                &&& forall|k: int| 0 <= k < old(self).items_view().len() && k != (a as int) ==>
                    final(self).items_view()[k] == old(self).items_view()[k]
            },
    {
        let a = match self.active_idx {
            Some(a) => a,
            None => return Err(KernelError::QueueItemNotActive),
        };
        if self.items[a].state != QueueItemState::Submitted {
            return Err(KernelError::InvalidStateTransition);
        }
        let mut item = self.items[a];
        item.state = QueueItemState::Accepted;
        self.items.set(a, item);
        Ok(())
    }

    /// `Submitted -> Rejected`: provider rejected the submission (item may be restored for FIFO retry).
    pub fn reject_active(&mut self) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).items_view().len() == old(self).items_view().len(),
            final(self).active_idx_spec() == old(self).active_idx_spec(),
            final(self).first_deferred_idx_spec() == old(self).first_deferred_idx_spec(),
            final(self).continuation_spec() == old(self).continuation_spec(),
            forall|i: int| 0 <= i < old(self).items_view().len() ==> {
                &&& final(self).items_view()[i].id == old(self).items_view()[i].id
                &&& final(self).items_view()[i].seq_no == old(self).items_view()[i].seq_no
                &&& final(self).items_view()[i].kind == old(self).items_view()[i].kind
                &&& final(self).items_view()[i].payload_digest == old(self).items_view()[i].payload_digest
            },
            res.is_ok() ==> {
                &&& old(self).active_idx_spec().is_some()
                &&& final(self).items_view()[old(self).active_idx_spec().unwrap() as int].state == QueueItemState::Rejected
            },
    {
        let a = match self.active_idx {
            Some(a) => a,
            None => return Err(KernelError::QueueItemNotActive),
        };
        if self.items[a].state != QueueItemState::Submitted {
            return Err(KernelError::InvalidStateTransition);
        }
        let mut item = self.items[a];
        item.state = QueueItemState::Rejected;
        self.items.set(a, item);
        Ok(())
    }

    /// `Submitted -> Uncertain`: disconnect/timeout left acknowledgement uncertain.
    ///
    /// Immediately invalidates the affected live-steering continuation epoch (`ContinuationStatus::Invalidated`),
    /// preventing replay against the uncertain continuation.
    pub fn mark_active_uncertain(&mut self) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).items_view().len() == old(self).items_view().len(),
            final(self).active_idx_spec() == old(self).active_idx_spec(),
            final(self).first_deferred_idx_spec() == old(self).first_deferred_idx_spec(),
            forall|i: int| 0 <= i < old(self).items_view().len() ==> {
                &&& final(self).items_view()[i].id == old(self).items_view()[i].id
                &&& final(self).items_view()[i].seq_no == old(self).items_view()[i].seq_no
                &&& final(self).items_view()[i].kind == old(self).items_view()[i].kind
                &&& final(self).items_view()[i].payload_digest == old(self).items_view()[i].payload_digest
            },
            (old(self).active_idx_spec().is_some()
                && old(self).items_view()[old(self).active_idx_spec().unwrap() as int].state == QueueItemState::Submitted) ==> res.is_ok(),
            res.is_ok() ==> {
                let a = old(self).active_idx_spec().unwrap();
                &&& old(self).active_idx_spec().is_some()
                &&& final(self).items_view()[a as int].state == QueueItemState::Uncertain
                &&& forall|k: int| 0 <= k < old(self).items_view().len() && k != (a as int) ==>
                    final(self).items_view()[k] == old(self).items_view()[k]
                &&& match old(self).items_view()[a as int].submitted_epoch {
                    Some(ep) => !final(self).is_continuation_valid_for(ep)
                        && final(self).continuation_spec() == (ContinuationStatus::Invalidated { epoch: ep }),
                    None => true,
                }
            },
    {
        let a = match self.active_idx {
            Some(a) => a,
            None => return Err(KernelError::QueueItemNotActive),
        };
        if self.items[a].state != QueueItemState::Submitted {
            return Err(KernelError::InvalidStateTransition);
        }
        let mut item = self.items[a];
        item.state = QueueItemState::Uncertain;
        if let Some(ep) = item.submitted_epoch {
            self.continuation = ContinuationStatus::Invalidated { epoch: ep };
        }
        self.items.set(a, item);
        Ok(())
    }

    /// `{Accepted, Uncertain} -> Recorded`: adopts the active item into canonical history and releases ownership.
    pub fn record_active(&mut self) -> (res: Result<usize, KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).items_view().len() == old(self).items_view().len(),
            final(self).first_deferred_idx_spec() == old(self).first_deferred_idx_spec(),
            final(self).continuation_spec() == old(self).continuation_spec(),
            forall|i: int| 0 <= i < old(self).items_view().len() ==> {
                &&& final(self).items_view()[i].id == old(self).items_view()[i].id
                &&& final(self).items_view()[i].seq_no == old(self).items_view()[i].seq_no
                &&& final(self).items_view()[i].kind == old(self).items_view()[i].kind
                &&& final(self).items_view()[i].payload_digest == old(self).items_view()[i].payload_digest
            },
            (old(self).active_idx_spec().is_some()
                && (old(self).items_view()[old(self).active_idx_spec().unwrap() as int].state == QueueItemState::Accepted
                    || old(self).items_view()[old(self).active_idx_spec().unwrap() as int].state == QueueItemState::Uncertain)) ==> res.is_ok(),
            res.is_ok() ==> {
                let a = res.unwrap();
                &&& old(self).active_idx_spec() == Some(a)
                &&& final(self).active_idx_spec().is_none()
                &&& final(self).items_view()[a as int].state == QueueItemState::Recorded
                &&& forall|k: int| 0 <= k < old(self).items_view().len() && k != (a as int) ==>
                    final(self).items_view()[k] == old(self).items_view()[k]
            },
    {
        let a = match self.active_idx {
            Some(a) => a,
            None => return Err(KernelError::QueueItemNotActive),
        };
        let st = self.items[a].state;
        if st != QueueItemState::Accepted && st != QueueItemState::Uncertain {
            return Err(KernelError::InvalidStateTransition);
        }
        let mut item = self.items[a];
        item.state = QueueItemState::Recorded;
        self.items.set(a, item);
        self.active_idx = None;
        Ok(a)
    }

    /// `{Rejected, Uncertain} -> Restored`: restores the active item to deferred ownership and
    /// activates the FIFO monotonicity freeze so later `Queued` items cannot leapfrog it.
    pub fn restore_active(&mut self) -> (res: Result<usize, KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).items_view().len() == old(self).items_view().len(),
            final(self).continuation_spec() == old(self).continuation_spec(),
            forall|i: int| 0 <= i < old(self).items_view().len() ==> {
                &&& final(self).items_view()[i].id == old(self).items_view()[i].id
                &&& final(self).items_view()[i].seq_no == old(self).items_view()[i].seq_no
                &&& final(self).items_view()[i].kind == old(self).items_view()[i].kind
                &&& final(self).items_view()[i].payload_digest == old(self).items_view()[i].payload_digest
            },
            (old(self).active_idx_spec().is_some()
                && (old(self).items_view()[old(self).active_idx_spec().unwrap() as int].state == QueueItemState::Rejected
                    || old(self).items_view()[old(self).active_idx_spec().unwrap() as int].state == QueueItemState::Uncertain)) ==> res.is_ok(),
            res.is_ok() ==> {
                let a = res.unwrap();
                &&& old(self).active_idx_spec() == Some(a)
                &&& final(self).active_idx_spec().is_none()
                &&& final(self).items_view()[a as int].state == QueueItemState::Restored
                &&& final(self).fifo_frozen_spec()
                &&& forall|k: int| 0 <= k < old(self).items_view().len() && k != (a as int) ==>
                    final(self).items_view()[k] == old(self).items_view()[k]
            },
    {
        let a = match self.active_idx {
            Some(a) => a,
            None => return Err(KernelError::QueueItemNotActive),
        };
        let st = self.items[a].state;
        if st != QueueItemState::Rejected && st != QueueItemState::Uncertain {
            return Err(KernelError::InvalidStateTransition);
        }
        let mut item = self.items[a];
        item.state = QueueItemState::Restored;
        self.items.set(a, item);
        self.active_idx = None;
        self.first_deferred_idx = match self.first_deferred_idx {
            None => Some(a),
            Some(prev) => {
                if a < prev {
                    Some(a)
                } else {
                    Some(prev)
                }
            },
        };
        Ok(a)
    }
}

impl KernelMachine for SteeringQueue {
    open spec fn inv(&self) -> bool {
        self.well_formed()
    }
}

} // verus!
