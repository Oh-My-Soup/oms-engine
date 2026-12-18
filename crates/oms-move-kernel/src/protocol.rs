use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::std_specs::cmp::PartialEqSpecImpl;

use crate::types::{
    LeaseEpoch, MoveKernelError, MoveTxId, NodeId, NodeMoveMode, PayloadDigest256, SessionRev,
    WriterId,
};

verus! {

fn opt_tx_eq(a: Option<MoveTxId>, b: Option<MoveTxId>) -> (res: bool)
    ensures
        res == (a == b),
{
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

fn opt_node_eq(a: Option<NodeId>, b: Option<NodeId>) -> (res: bool)
    ensures
        res == (a == b),
{
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

/// Durable storage state of the outbound `Source` node participating in a 2PC session move.
#[derive(Debug, Clone, Copy)]
pub struct SourceNodeState {
    pub node_id: NodeId,
    pub mode: NodeMoveMode,
    pub rev: SessionRev,
    pub snapshot_digest: PayloadDigest256,
    pub lease_holder: WriterId,
    pub lease_epoch: LeaseEpoch,
    pub lease_valid: bool,
    pub active_tx: Option<MoveTxId>,
    pub target_dest: Option<NodeId>,
}

impl SourceNodeState {
    /// Construct a fresh `Active` source node holding a valid writer lease.
    pub fn new_active(
        node_id: NodeId,
        rev: SessionRev,
        snapshot_digest: PayloadDigest256,
        lease_holder: WriterId,
        lease_epoch: LeaseEpoch,
    ) -> (res: Self)
        ensures
            res == (SourceNodeState {
                node_id,
                mode: NodeMoveMode::Active,
                rev,
                snapshot_digest,
                lease_holder,
                lease_epoch,
                lease_valid: true,
                active_tx: None,
                target_dest: None,
            }),
    {
        SourceNodeState {
            node_id,
            mode: NodeMoveMode::Active,
            rev,
            snapshot_digest,
            lease_holder,
            lease_epoch,
            lease_valid: true,
            active_tx: None,
            target_dest: None,
        }
    }

    /// Evaluate a fenced transactional write attempt against this source node.
    pub fn validate_fenced_write(
        &self,
        expected_rev: SessionRev,
        writer_id: WriterId,
        expected_epoch: LeaseEpoch,
    ) -> (res: Result<SessionRev, MoveKernelError>)
        ensures
            !self.mode.permits_mutation_spec() ==>
                res == Err::<SessionRev, MoveKernelError>(MoveKernelError::SplitBrainBlocked),
            (self.mode.permits_mutation_spec()
                && (!self.lease_valid
                    || self.lease_holder != writer_id
                    || self.lease_epoch != expected_epoch)) ==>
                res == Err::<SessionRev, MoveKernelError>(MoveKernelError::StaleSourceFence),
            (self.mode.permits_mutation_spec()
                && self.lease_valid
                && self.lease_holder == writer_id
                && self.lease_epoch == expected_epoch
                && self.rev != expected_rev) ==>
                res == Err::<SessionRev, MoveKernelError>(MoveKernelError::RevisionMismatch),
            res.is_ok() <==> (
                fenced_write_admitted_spec(
                    self.mode,
                    self.rev,
                    self.lease_holder,
                    self.lease_epoch,
                    self.lease_valid,
                    expected_rev,
                    writer_id,
                    expected_epoch,
                )
                && self.rev.0 < u64::MAX
            ),
            res.is_ok() ==>
                res == Ok::<SessionRev, MoveKernelError>(SessionRev((self.rev.0 + 1) as u64)),
    {
        validate_fenced_write_on_node(
            self.mode,
            self.rev,
            self.lease_holder,
            self.lease_epoch,
            self.lease_valid,
            expected_rev,
            writer_id,
            expected_epoch,
        )
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for SourceNodeState {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for SourceNodeState {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        self.node_id == other.node_id
            && self.mode == other.mode
            && self.rev == other.rev
            && self.snapshot_digest == other.snapshot_digest
            && self.lease_holder == other.lease_holder
            && self.lease_epoch == other.lease_epoch
            && self.lease_valid == other.lease_valid
            && opt_tx_eq(self.active_tx, other.active_tx)
            && opt_node_eq(self.target_dest, other.target_dest)
    }
}

impl Eq for SourceNodeState {}

/// Durable storage state of the inbound `Destination` node participating in a 2PC session move.
#[derive(Debug, Clone, Copy)]
pub struct DestNodeState {
    pub node_id: NodeId,
    pub mode: NodeMoveMode,
    pub rev: SessionRev,
    pub snapshot_digest: PayloadDigest256,
    pub lease_holder: WriterId,
    pub lease_epoch: LeaseEpoch,
    pub lease_valid: bool,
    pub active_tx: Option<MoveTxId>,
    pub source_node: Option<NodeId>,
}

impl DestNodeState {
    /// Evaluate a fenced transactional write attempt against this destination node.
    pub fn validate_fenced_write(
        &self,
        expected_rev: SessionRev,
        writer_id: WriterId,
        expected_epoch: LeaseEpoch,
    ) -> (res: Result<SessionRev, MoveKernelError>)
        ensures
            !self.mode.permits_mutation_spec() ==>
                res == Err::<SessionRev, MoveKernelError>(MoveKernelError::SplitBrainBlocked),
            (self.mode.permits_mutation_spec()
                && (!self.lease_valid
                    || self.lease_holder != writer_id
                    || self.lease_epoch != expected_epoch)) ==>
                res == Err::<SessionRev, MoveKernelError>(MoveKernelError::StaleDestFence),
            (self.mode.permits_mutation_spec()
                && self.lease_valid
                && self.lease_holder == writer_id
                && self.lease_epoch == expected_epoch
                && self.rev != expected_rev) ==>
                res == Err::<SessionRev, MoveKernelError>(MoveKernelError::RevisionMismatch),
            res.is_ok() <==> (
                fenced_write_admitted_spec(
                    self.mode,
                    self.rev,
                    self.lease_holder,
                    self.lease_epoch,
                    self.lease_valid,
                    expected_rev,
                    writer_id,
                    expected_epoch,
                )
                && self.rev.0 < u64::MAX
            ),
            res.is_ok() ==>
                res == Ok::<SessionRev, MoveKernelError>(SessionRev((self.rev.0 + 1) as u64)),
    {
        if !self.mode.permits_mutation() {
            return Err(MoveKernelError::SplitBrainBlocked);
        }
        if !self.lease_valid
            || self.lease_holder != writer_id
            || self.lease_epoch != expected_epoch
        {
            return Err(MoveKernelError::StaleDestFence);
        }
        if self.rev != expected_rev {
            return Err(MoveKernelError::RevisionMismatch);
        }
        self.rev.checked_next()
    }

    /// Promote a committed `Active` destination replica into a clean `SourceNodeState` for a
    /// subsequent outbound move to another storage node.
    pub fn into_active_source(&self) -> (res: Result<SourceNodeState, MoveKernelError>)
        ensures
            self.mode != NodeMoveMode::Active ==>
                res == Err::<SourceNodeState, MoveKernelError>(MoveKernelError::SourceNotActive),
            (self.mode == NodeMoveMode::Active && !self.lease_valid) ==>
                res == Err::<SourceNodeState, MoveKernelError>(MoveKernelError::StaleDestFence),
            (self.mode == NodeMoveMode::Active && self.lease_valid) ==>
                res == Ok::<SourceNodeState, MoveKernelError>(SourceNodeState {
                    node_id: self.node_id,
                    mode: NodeMoveMode::Active,
                    rev: self.rev,
                    snapshot_digest: self.snapshot_digest,
                    lease_holder: self.lease_holder,
                    lease_epoch: self.lease_epoch,
                    lease_valid: true,
                    active_tx: None,
                    target_dest: None,
                }),
    {
        if self.mode != NodeMoveMode::Active {
            return Err(MoveKernelError::SourceNotActive);
        }
        if !self.lease_valid {
            return Err(MoveKernelError::StaleDestFence);
        }
        Ok(SourceNodeState {
            node_id: self.node_id,
            mode: NodeMoveMode::Active,
            rev: self.rev,
            snapshot_digest: self.snapshot_digest,
            lease_holder: self.lease_holder,
            lease_epoch: self.lease_epoch,
            lease_valid: true,
            active_tx: None,
            target_dest: None,
        })
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for DestNodeState {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for DestNodeState {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        self.node_id == other.node_id
            && self.mode == other.mode
            && self.rev == other.rev
            && self.snapshot_digest == other.snapshot_digest
            && self.lease_holder == other.lease_holder
            && self.lease_epoch == other.lease_epoch
            && self.lease_valid == other.lease_valid
            && opt_tx_eq(self.active_tx, other.active_tx)
            && opt_node_eq(self.source_node, other.source_node)
    }
}

impl Eq for DestNodeState {}

/// Durable 2PC coordinator decision record.
#[derive(Debug, Clone, Copy)]
pub enum CoordinatorDecision {
    /// Prepare phase in flight; coordinator may still conservatively abort.
    Pending,
    /// Commit durably decided; abort is permanently forbidden to prevent split-brain.
    Commit,
    /// Abort durably decided; destination inbound discarded and source restored with bumped fence.
    Abort,
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for CoordinatorDecision {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for CoordinatorDecision {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (CoordinatorDecision::Pending, CoordinatorDecision::Pending) => true,
            (CoordinatorDecision::Commit, CoordinatorDecision::Commit) => true,
            (CoordinatorDecision::Abort, CoordinatorDecision::Abort) => true,
            _ => false,
        }
    }
}

impl Eq for CoordinatorDecision {}

/// Pure specification of transactional fencing CAS admission on a storage node (RFC-0001 §4.4 Slot 4):
/// `mode.permits_mutation() && lease_valid && lease_holder == writer_id && lease_epoch == expected_epoch && node_rev == expected_rev`.
pub open spec fn fenced_write_admitted_spec(
    mode: NodeMoveMode,
    node_rev: SessionRev,
    lease_holder: WriterId,
    lease_epoch: LeaseEpoch,
    lease_valid: bool,
    expected_rev: SessionRev,
    writer_id: WriterId,
    expected_epoch: LeaseEpoch,
) -> bool {
    &&& mode.permits_mutation_spec()
    &&& lease_valid
    &&& lease_holder == writer_id
    &&& lease_epoch == expected_epoch
    &&& node_rev == expected_rev
}

/// Verified fenced transactional CAS write validator on any storage node.
///
/// Proves that mutations are unconditionally rejected whenever `!mode.permits_mutation()`,
/// whenever the writer lease is invalid or stale, or whenever the expected CAS revision mismatches.
pub fn validate_fenced_write_on_node(
    mode: NodeMoveMode,
    node_rev: SessionRev,
    lease_holder: WriterId,
    lease_epoch: LeaseEpoch,
    lease_valid: bool,
    expected_rev: SessionRev,
    writer_id: WriterId,
    expected_epoch: LeaseEpoch,
) -> (res: Result<SessionRev, MoveKernelError>)
    ensures
        !mode.permits_mutation_spec() ==>
            res == Err::<SessionRev, MoveKernelError>(MoveKernelError::SplitBrainBlocked),
        (mode.permits_mutation_spec()
            && (!lease_valid || lease_holder != writer_id || lease_epoch != expected_epoch)) ==>
            res == Err::<SessionRev, MoveKernelError>(MoveKernelError::StaleSourceFence),
        (mode.permits_mutation_spec()
            && lease_valid
            && lease_holder == writer_id
            && lease_epoch == expected_epoch
            && node_rev != expected_rev) ==>
            res == Err::<SessionRev, MoveKernelError>(MoveKernelError::RevisionMismatch),
        (fenced_write_admitted_spec(
            mode,
            node_rev,
            lease_holder,
            lease_epoch,
            lease_valid,
            expected_rev,
            writer_id,
            expected_epoch,
        ) && node_rev.0 == u64::MAX) ==>
            res == Err::<SessionRev, MoveKernelError>(MoveKernelError::CounterOverflow),
        res.is_ok() <==> (
            fenced_write_admitted_spec(
                mode,
                node_rev,
                lease_holder,
                lease_epoch,
                lease_valid,
                expected_rev,
                writer_id,
                expected_epoch,
            )
            && node_rev.0 < u64::MAX
        ),
        res.is_ok() ==>
            res == Ok::<SessionRev, MoveKernelError>(SessionRev((node_rev.0 + 1) as u64)),
{
    if !mode.permits_mutation() {
        return Err(MoveKernelError::SplitBrainBlocked);
    }
    if !lease_valid || lease_holder != writer_id || lease_epoch != expected_epoch {
        return Err(MoveKernelError::StaleSourceFence);
    }
    if node_rev != expected_rev {
        return Err(MoveKernelError::RevisionMismatch);
    }
    node_rev.checked_next()
}

/// Verus-verified Distributed Two-Phase Session Move (`2PC`) State Machine (RFC-0001 §4.4 Slot 4).
#[derive(Debug, Clone, Copy)]
pub struct Move2pcMachine {
    pub tx_id: MoveTxId,
    pub expected_rev: SessionRev,
    pub expected_digest: PayloadDigest256,
    pub decision: CoordinatorDecision,
    pub source: SourceNodeState,
    pub dest: DestNodeState,
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for Move2pcMachine {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for Move2pcMachine {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        self.tx_id == other.tx_id
            && self.expected_rev == other.expected_rev
            && self.expected_digest == other.expected_digest
            && self.decision == other.decision
            && self.source == other.source
            && self.dest == other.dest
    }
}

impl Eq for Move2pcMachine {}

impl Move2pcMachine {
    /// Full inductive protocol invariant (`Init ==> Inv` and `Inv && Step ==> Inv`).
    ///
    /// Machine-checked properties implied directly by `self.inv()`:
    /// - Distinct source and destination storage nodes and non-zero transaction ID.
    /// - Mutual exclusion: `!(self.source.mode.permits_mutation_spec() && self.dest.mode.permits_mutation_spec())`.
    /// - Lease validity discipline: non-mutable nodes never hold `lease_valid == true`.
    /// - Lossless snapshot preservation: whenever `dest.mode == Active`, `decision == Commit`,
    ///   `dest.rev == expected_rev`, `dest.snapshot_digest == expected_digest`, and
    ///   `!source.mode.permits_mutation_spec()`.
    pub open spec fn inv(&self) -> bool {
        &&& self.tx_id.0 > 0
        &&& self.source.node_id != self.dest.node_id
        &&& self.source.rev == self.expected_rev
        &&& self.source.snapshot_digest == self.expected_digest
        &&& (
            self.source.mode == NodeMoveMode::Active
            || self.source.mode == NodeMoveMode::PreparingMove
            || self.source.mode == NodeMoveMode::MovedOut
        )
        &&& (
            self.dest.mode == NodeMoveMode::Unallocated
            || self.dest.mode == NodeMoveMode::PreparedInbound
            || self.dest.mode == NodeMoveMode::Active
            || self.dest.mode == NodeMoveMode::AbortedInbound
        )
        &&& (!self.source.mode.permits_mutation_spec() ==> !self.source.lease_valid)
        &&& (!self.dest.mode.permits_mutation_spec() ==> !self.dest.lease_valid)
        &&& match self.decision {
            CoordinatorDecision::Pending => {
                ||| (
                    self.source.mode == NodeMoveMode::Active
                    && self.source.active_tx.is_none()
                    && self.dest.mode == NodeMoveMode::Unallocated
                    && self.dest.active_tx.is_none()
                )
                ||| (
                    self.source.mode == NodeMoveMode::PreparingMove
                    && self.source.active_tx == Some(self.tx_id)
                    && self.source.target_dest == Some(self.dest.node_id)
                    && self.dest.mode == NodeMoveMode::Unallocated
                    && self.dest.active_tx.is_none()
                )
                ||| (
                    self.source.mode == NodeMoveMode::PreparingMove
                    && self.source.active_tx == Some(self.tx_id)
                    && self.source.target_dest == Some(self.dest.node_id)
                    && self.dest.mode == NodeMoveMode::PreparedInbound
                    && self.dest.active_tx == Some(self.tx_id)
                    && self.dest.source_node == Some(self.source.node_id)
                    && self.dest.rev == self.expected_rev
                    && self.dest.snapshot_digest == self.expected_digest
                )
            }
            CoordinatorDecision::Commit => {
                &&& (
                    self.source.mode == NodeMoveMode::PreparingMove
                    || self.source.mode == NodeMoveMode::MovedOut
                )
                &&& self.source.active_tx == Some(self.tx_id)
                &&& self.source.target_dest == Some(self.dest.node_id)
                &&& (
                    (
                        self.source.mode == NodeMoveMode::PreparingMove
                        && self.dest.mode == NodeMoveMode::PreparedInbound
                    )
                    || (
                        (self.source.mode == NodeMoveMode::PreparingMove
                            || self.source.mode == NodeMoveMode::MovedOut)
                        && self.dest.mode == NodeMoveMode::Active
                        && self.dest.lease_valid
                    )
                )
                &&& self.dest.active_tx == Some(self.tx_id)
                &&& self.dest.source_node == Some(self.source.node_id)
                &&& self.dest.rev == self.expected_rev
                &&& self.dest.snapshot_digest == self.expected_digest
            }
            CoordinatorDecision::Abort => {
                &&& self.source.mode == NodeMoveMode::Active
                &&& self.source.lease_valid
                &&& self.source.active_tx.is_none()
                &&& self.source.target_dest.is_none()
                &&& self.dest.mode == NodeMoveMode::AbortedInbound
                &&& !self.dest.lease_valid
            }
        }
    }

    /// Runtime executable mirror of `self.inv()`.
    pub fn check_inv(&self) -> (res: bool)
        ensures
            res == self.inv(),
    {
        if self.tx_id.0 == 0 || self.source.node_id == self.dest.node_id {
            return false;
        }
        if self.source.rev != self.expected_rev
            || self.source.snapshot_digest != self.expected_digest
        {
            return false;
        }
        let valid_src_mode = self.source.mode == NodeMoveMode::Active
            || self.source.mode == NodeMoveMode::PreparingMove
            || self.source.mode == NodeMoveMode::MovedOut;
        if !valid_src_mode {
            return false;
        }
        let valid_dst_mode = self.dest.mode == NodeMoveMode::Unallocated
            || self.dest.mode == NodeMoveMode::PreparedInbound
            || self.dest.mode == NodeMoveMode::Active
            || self.dest.mode == NodeMoveMode::AbortedInbound;
        if !valid_dst_mode {
            return false;
        }
        if !self.source.mode.permits_mutation() && self.source.lease_valid {
            return false;
        }
        if !self.dest.mode.permits_mutation() && self.dest.lease_valid {
            return false;
        }
        match self.decision {
            CoordinatorDecision::Pending => {
                let p0 = self.source.mode == NodeMoveMode::Active
                    && opt_tx_eq(self.source.active_tx, None)
                    && self.dest.mode == NodeMoveMode::Unallocated
                    && opt_tx_eq(self.dest.active_tx, None);
                let p1 = self.source.mode == NodeMoveMode::PreparingMove
                    && opt_tx_eq(self.source.active_tx, Some(self.tx_id))
                    && opt_node_eq(self.source.target_dest, Some(self.dest.node_id))
                    && self.dest.mode == NodeMoveMode::Unallocated
                    && opt_tx_eq(self.dest.active_tx, None);
                let p2 = self.source.mode == NodeMoveMode::PreparingMove
                    && opt_tx_eq(self.source.active_tx, Some(self.tx_id))
                    && opt_node_eq(self.source.target_dest, Some(self.dest.node_id))
                    && self.dest.mode == NodeMoveMode::PreparedInbound
                    && opt_tx_eq(self.dest.active_tx, Some(self.tx_id))
                    && opt_node_eq(self.dest.source_node, Some(self.source.node_id))
                    && self.dest.rev == self.expected_rev
                    && self.dest.snapshot_digest == self.expected_digest;
                p0 || p1 || p2
            }
            CoordinatorDecision::Commit => {
                let src_ok = (self.source.mode == NodeMoveMode::PreparingMove
                    || self.source.mode == NodeMoveMode::MovedOut)
                    && opt_tx_eq(self.source.active_tx, Some(self.tx_id))
                    && opt_node_eq(self.source.target_dest, Some(self.dest.node_id));
                let phase_ok = (self.source.mode == NodeMoveMode::PreparingMove
                    && self.dest.mode == NodeMoveMode::PreparedInbound)
                    || ((self.source.mode == NodeMoveMode::PreparingMove
                        || self.source.mode == NodeMoveMode::MovedOut)
                        && self.dest.mode == NodeMoveMode::Active
                        && self.dest.lease_valid);
                let dst_ok = opt_tx_eq(self.dest.active_tx, Some(self.tx_id))
                    && opt_node_eq(self.dest.source_node, Some(self.source.node_id))
                    && self.dest.rev == self.expected_rev
                    && self.dest.snapshot_digest == self.expected_digest;
                src_ok && phase_ok && dst_ok
            }
            CoordinatorDecision::Abort => {
                self.source.mode == NodeMoveMode::Active
                    && self.source.lease_valid
                    && opt_tx_eq(self.source.active_tx, None)
                    && opt_node_eq(self.source.target_dest, None)
                    && self.dest.mode == NodeMoveMode::AbortedInbound
                    && !self.dest.lease_valid
            }
        }
    }

    /// Initialize a new 2PC session move from an `Active` source node to a distinct destination node.
    ///
    /// Establishes `Init ==> Inv` and rejects `tx_id.0 == 0`, `source.node_id == dest_node_id`,
    /// `source.mode != NodeMoveMode::Active`, or an already-occupied `source.active_tx`.
    pub fn init_move(
        tx_id: MoveTxId,
        source: SourceNodeState,
        dest_node_id: NodeId,
        initial_dest_epoch: LeaseEpoch,
    ) -> (res: Result<Move2pcMachine, MoveKernelError>)
        ensures
            tx_id.0 == 0 ==>
                res == Err::<Move2pcMachine, MoveKernelError>(MoveKernelError::TxMismatch),
            (tx_id.0 > 0 && source.node_id == dest_node_id) ==>
                res == Err::<Move2pcMachine, MoveKernelError>(MoveKernelError::DistinctNodesRequired),
            (tx_id.0 > 0 && source.node_id != dest_node_id && source.mode != NodeMoveMode::Active) ==>
                res == Err::<Move2pcMachine, MoveKernelError>(MoveKernelError::SourceNotActive),
            (tx_id.0 > 0
                && source.node_id != dest_node_id
                && source.mode == NodeMoveMode::Active
                && source.active_tx.is_some()) ==>
                res == Err::<Move2pcMachine, MoveKernelError>(MoveKernelError::TxMismatch),
            res.is_ok() <==> (
                tx_id.0 > 0
                && source.node_id != dest_node_id
                && source.mode == NodeMoveMode::Active
                && source.active_tx.is_none()
            ),
            res.is_ok() ==> (
                res.unwrap().inv()
                && !(res.unwrap().source.mode.permits_mutation_spec()
                    && res.unwrap().dest.mode.permits_mutation_spec())
                && res.unwrap().tx_id == tx_id
                && res.unwrap().expected_rev == source.rev
                && res.unwrap().expected_digest == source.snapshot_digest
                && res.unwrap().decision == CoordinatorDecision::Pending
                && res.unwrap().source == source
                && res.unwrap().dest.node_id == dest_node_id
                && res.unwrap().dest.mode == NodeMoveMode::Unallocated
                && res.unwrap().dest.lease_epoch == initial_dest_epoch
                && !res.unwrap().dest.lease_valid
                && res.unwrap().dest.active_tx.is_none()
                && res.unwrap().dest.source_node == Some(source.node_id)
            ),
    {
        if tx_id.0 == 0 {
            return Err(MoveKernelError::TxMismatch);
        }
        if source.node_id == dest_node_id {
            return Err(MoveKernelError::DistinctNodesRequired);
        }
        if source.mode != NodeMoveMode::Active {
            return Err(MoveKernelError::SourceNotActive);
        }
        if source.active_tx.is_some() {
            return Err(MoveKernelError::TxMismatch);
        }
        let dest = DestNodeState {
            node_id: dest_node_id,
            mode: NodeMoveMode::Unallocated,
            rev: SessionRev::new(0),
            snapshot_digest: PayloadDigest256::zero(),
            lease_holder: WriterId::new(0),
            lease_epoch: initial_dest_epoch,
            lease_valid: false,
            active_tx: None,
            source_node: Some(source.node_id),
        };
        Ok(Move2pcMachine {
            tx_id,
            expected_rev: source.rev,
            expected_digest: source.snapshot_digest,
            decision: CoordinatorDecision::Pending,
            source,
            dest,
        })
    }

    /// Phase 1a (`Prepare Source`): fence out writers on `source` (`mode = PreparingMove`,
    /// `lease_valid = false`, `lease_epoch = checked_next()`, `active_tx = Some(tx_id)`).
    ///
    /// Idempotent if `source` is already `PreparingMove` for the same `tx_id`.
    pub fn prepare_source(&mut self) -> (res: Result<LeaseEpoch, MoveKernelError>)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            !(final(self).source.mode.permits_mutation_spec()
                && final(self).dest.mode.permits_mutation_spec()),
            res.is_err() ==> *final(self) == *old(self),
            final(self).source.lease_epoch.0 >= old(self).source.lease_epoch.0,
            final(self).dest.lease_epoch == old(self).dest.lease_epoch,
            // Rejections
            old(self).decision == CoordinatorDecision::Abort ==>
                res == Err::<LeaseEpoch, MoveKernelError>(MoveKernelError::AbortAlreadyDecided),
            old(self).source.mode == NodeMoveMode::MovedOut ==>
                res == Err::<LeaseEpoch, MoveKernelError>(MoveKernelError::CommitAlreadyDecided),
            (old(self).decision == CoordinatorDecision::Pending
                && old(self).source.mode == NodeMoveMode::Active
                && old(self).source.lease_epoch.0 == u64::MAX) ==>
                res == Err::<LeaseEpoch, MoveKernelError>(MoveKernelError::CounterOverflow),
            // Idempotent no-op retry branch
            (old(self).source.mode == NodeMoveMode::PreparingMove
                && old(self).source.active_tx == Some(old(self).tx_id)) ==> (
                res == Ok::<LeaseEpoch, MoveKernelError>(old(self).source.lease_epoch)
                && *final(self) == *old(self)
            ),
            // Fresh transition branch
            (old(self).decision == CoordinatorDecision::Pending
                && old(self).source.mode == NodeMoveMode::Active
                && old(self).source.lease_epoch.0 < u64::MAX) ==> (
                res == Ok::<LeaseEpoch, MoveKernelError>(
                    LeaseEpoch((old(self).source.lease_epoch.0 + 1) as u64)
                )
                && final(self).source.mode == NodeMoveMode::PreparingMove
                && !final(self).source.lease_valid
                && !final(self).source.mode.permits_mutation_spec()
                && final(self).source.lease_epoch.0 == old(self).source.lease_epoch.0 + 1
                && final(self).source.active_tx == Some(old(self).tx_id)
                && final(self).source.target_dest == Some(old(self).dest.node_id)
                && final(self).source.rev == old(self).source.rev
                && final(self).source.snapshot_digest == old(self).source.snapshot_digest
                && final(self).dest == old(self).dest
                && final(self).decision == CoordinatorDecision::Pending
            ),
            // Monotonic lease fencing property (Theorem 3)
            res.is_ok() ==> (
                *final(self) == *old(self)
                || final(self).source.lease_epoch.0 > old(self).source.lease_epoch.0
            ),
    {
        if self.decision == CoordinatorDecision::Abort {
            return Err(MoveKernelError::AbortAlreadyDecided);
        }
        if self.source.mode == NodeMoveMode::PreparingMove {
            if !opt_tx_eq(self.source.active_tx, Some(self.tx_id)) {
                return Err(MoveKernelError::TxMismatch);
            }
            return Ok(self.source.lease_epoch);
        }
        if self.source.mode == NodeMoveMode::MovedOut {
            return Err(MoveKernelError::CommitAlreadyDecided);
        }
        if self.decision != CoordinatorDecision::Pending
            || self.source.mode != NodeMoveMode::Active
            || self.dest.mode != NodeMoveMode::Unallocated
        {
            return Err(MoveKernelError::InvalidPhaseTransition);
        }
        if self.source.active_tx.is_some() {
            return Err(MoveKernelError::TxMismatch);
        }
        let next_epoch = match self.source.lease_epoch.checked_next() {
            Ok(ep) => ep,
            Err(e) => return Err(e),
        };
        self.source.mode = NodeMoveMode::PreparingMove;
        self.source.lease_valid = false;
        self.source.lease_epoch = next_epoch;
        self.source.active_tx = Some(self.tx_id);
        self.source.target_dest = Some(self.dest.node_id);
        Ok(next_epoch)
    }

    /// Phase 1b (`Prepare Destination`): verify `source` is `PreparingMove` for `tx_id`,
    /// verify `staged_rev == expected_rev` and `staged_digest == expected_digest`, and stage
    /// `PreparedInbound` on `dest` (`lease_valid = false`, `permits_mutation() == false`).
    ///
    /// Idempotent if `dest` is already `PreparedInbound` with matching `(tx_id, staged_rev, staged_digest)`.
    pub fn prepare_dest(
        &mut self,
        staged_rev: SessionRev,
        staged_digest: PayloadDigest256,
    ) -> (res: Result<LeaseEpoch, MoveKernelError>)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            !(final(self).source.mode.permits_mutation_spec()
                && final(self).dest.mode.permits_mutation_spec()),
            res.is_err() ==> *final(self) == *old(self),
            final(self).source.lease_epoch == old(self).source.lease_epoch,
            final(self).dest.lease_epoch.0 >= old(self).dest.lease_epoch.0,
            // Rejections
            old(self).decision == CoordinatorDecision::Abort ==>
                res == Err::<LeaseEpoch, MoveKernelError>(MoveKernelError::AbortAlreadyDecided),
            (old(self).decision != CoordinatorDecision::Abort
                && old(self).source.mode != NodeMoveMode::PreparingMove) ==>
                res == Err::<LeaseEpoch, MoveKernelError>(MoveKernelError::InvalidPhaseTransition),
            (old(self).decision != CoordinatorDecision::Abort
                && old(self).source.mode == NodeMoveMode::PreparingMove
                && staged_rev != old(self).expected_rev) ==>
                res == Err::<LeaseEpoch, MoveKernelError>(MoveKernelError::RevisionMismatch),
            (old(self).decision != CoordinatorDecision::Abort
                && old(self).source.mode == NodeMoveMode::PreparingMove
                && staged_rev == old(self).expected_rev
                && staged_digest != old(self).expected_digest) ==>
                res == Err::<LeaseEpoch, MoveKernelError>(MoveKernelError::DigestMismatch),
            // Idempotent no-op retry branch
            (old(self).decision != CoordinatorDecision::Abort
                && old(self).source.mode == NodeMoveMode::PreparingMove
                && old(self).dest.mode == NodeMoveMode::PreparedInbound
                && old(self).dest.active_tx == Some(old(self).tx_id)
                && staged_rev == old(self).expected_rev
                && staged_digest == old(self).expected_digest) ==> (
                res == Ok::<LeaseEpoch, MoveKernelError>(old(self).dest.lease_epoch)
                && *final(self) == *old(self)
            ),
            // Fresh transition branch
            (old(self).decision == CoordinatorDecision::Pending
                && old(self).source.mode == NodeMoveMode::PreparingMove
                && old(self).dest.mode == NodeMoveMode::Unallocated
                && staged_rev == old(self).expected_rev
                && staged_digest == old(self).expected_digest
                && old(self).dest.lease_epoch.0 < u64::MAX) ==> (
                res == Ok::<LeaseEpoch, MoveKernelError>(
                    LeaseEpoch((old(self).dest.lease_epoch.0 + 1) as u64)
                )
                && final(self).dest.mode == NodeMoveMode::PreparedInbound
                && !final(self).dest.lease_valid
                && !final(self).dest.mode.permits_mutation_spec()
                && final(self).dest.rev == staged_rev
                && final(self).dest.snapshot_digest == staged_digest
                && final(self).dest.active_tx == Some(old(self).tx_id)
                && final(self).dest.source_node == Some(old(self).source.node_id)
                && final(self).dest.lease_epoch.0 == old(self).dest.lease_epoch.0 + 1
                && final(self).source == old(self).source
                && final(self).decision == CoordinatorDecision::Pending
            ),
            (old(self).decision == CoordinatorDecision::Pending
                && old(self).source.mode == NodeMoveMode::PreparingMove
                && old(self).dest.mode == NodeMoveMode::Unallocated
                && staged_rev == old(self).expected_rev
                && staged_digest == old(self).expected_digest
                && old(self).dest.lease_epoch.0 == u64::MAX) ==>
                res == Err::<LeaseEpoch, MoveKernelError>(MoveKernelError::CounterOverflow),
            res.is_ok() ==> (
                final(self).decision != CoordinatorDecision::Abort
                && final(self).source.mode == NodeMoveMode::PreparingMove
                && final(self).dest.mode == NodeMoveMode::PreparedInbound
                && final(self).dest.active_tx == Some(final(self).tx_id)
                && staged_rev == final(self).expected_rev
                && staged_digest == final(self).expected_digest
                && res.unwrap() == final(self).dest.lease_epoch
                && (*final(self) == *old(self)
                    || final(self).dest.lease_epoch.0 > old(self).dest.lease_epoch.0)
            ),
    {
        if self.decision == CoordinatorDecision::Abort {
            return Err(MoveKernelError::AbortAlreadyDecided);
        }
        if self.source.mode != NodeMoveMode::PreparingMove {
            return Err(MoveKernelError::InvalidPhaseTransition);
        }
        if !opt_tx_eq(self.source.active_tx, Some(self.tx_id)) {
            return Err(MoveKernelError::TxMismatch);
        }
        if staged_rev != self.expected_rev {
            return Err(MoveKernelError::RevisionMismatch);
        }
        if staged_digest != self.expected_digest {
            return Err(MoveKernelError::DigestMismatch);
        }
        if self.dest.mode == NodeMoveMode::PreparedInbound {
            if !opt_tx_eq(self.dest.active_tx, Some(self.tx_id)) {
                return Err(MoveKernelError::TxMismatch);
            }
            if self.dest.rev != staged_rev {
                return Err(MoveKernelError::RevisionMismatch);
            }
            if self.dest.snapshot_digest != staged_digest {
                return Err(MoveKernelError::DigestMismatch);
            }
            return Ok(self.dest.lease_epoch);
        }
        if self.dest.mode == NodeMoveMode::Active {
            return Err(MoveKernelError::CommitAlreadyDecided);
        }
        if self.decision != CoordinatorDecision::Pending
            || self.dest.mode != NodeMoveMode::Unallocated
        {
            return Err(MoveKernelError::InvalidPhaseTransition);
        }
        if self.dest.active_tx.is_some() {
            return Err(MoveKernelError::TxMismatch);
        }
        let next_epoch = match self.dest.lease_epoch.checked_next() {
            Ok(ep) => ep,
            Err(e) => return Err(e),
        };
        self.dest.mode = NodeMoveMode::PreparedInbound;
        self.dest.rev = staged_rev;
        self.dest.snapshot_digest = staged_digest;
        self.dest.lease_epoch = next_epoch;
        self.dest.lease_valid = false;
        self.dest.active_tx = Some(self.tx_id);
        self.dest.source_node = Some(self.source.node_id);
        Ok(next_epoch)
    }

    /// Phase 2a (`Coordinator Decide Commit`): durably record `CoordinatorDecision::Commit`
    /// once both `source.mode == PreparingMove` and `dest.mode == PreparedInbound` hold.
    ///
    /// Idempotent if `decision == Commit`. Once `Commit` is decided, conservative abort is
    /// permanently disallowed to prevent split-brain.
    pub fn decide_commit(
        &mut self,
        new_dest_writer: WriterId,
    ) -> (res: Result<(), MoveKernelError>)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            !(final(self).source.mode.permits_mutation_spec()
                && final(self).dest.mode.permits_mutation_spec()),
            res.is_err() ==> *final(self) == *old(self),
            final(self).source.lease_epoch == old(self).source.lease_epoch,
            final(self).dest.lease_epoch == old(self).dest.lease_epoch,
            // Rejections
            old(self).decision == CoordinatorDecision::Abort ==>
                res == Err::<(), MoveKernelError>(MoveKernelError::AbortAlreadyDecided),
            (old(self).decision == CoordinatorDecision::Pending
                && (old(self).source.mode != NodeMoveMode::PreparingMove
                    || old(self).dest.mode != NodeMoveMode::PreparedInbound)) ==>
                res == Err::<(), MoveKernelError>(MoveKernelError::InvalidPhaseTransition),
            // Idempotent no-op retry branch
            old(self).decision == CoordinatorDecision::Commit ==> (
                res == Ok::<(), MoveKernelError>(())
                && *final(self) == *old(self)
            ),
            // Fresh decision branch
            (old(self).decision == CoordinatorDecision::Pending
                && old(self).source.mode == NodeMoveMode::PreparingMove
                && old(self).dest.mode == NodeMoveMode::PreparedInbound) ==> (
                res == Ok::<(), MoveKernelError>(())
                && final(self).decision == CoordinatorDecision::Commit
                && final(self).source == old(self).source
                && final(self).dest.mode == NodeMoveMode::PreparedInbound
                && final(self).dest.rev == old(self).dest.rev
                && final(self).dest.snapshot_digest == old(self).dest.snapshot_digest
                && final(self).dest.lease_holder == new_dest_writer
                && !final(self).dest.lease_valid
                && final(self).dest.active_tx == old(self).dest.active_tx
            ),
    {
        if self.decision == CoordinatorDecision::Abort {
            return Err(MoveKernelError::AbortAlreadyDecided);
        }
        if self.decision == CoordinatorDecision::Commit {
            return Ok(());
        }
        if self.source.mode != NodeMoveMode::PreparingMove
            || self.dest.mode != NodeMoveMode::PreparedInbound
        {
            return Err(MoveKernelError::InvalidPhaseTransition);
        }
        if !opt_tx_eq(self.source.active_tx, Some(self.tx_id))
            || !opt_tx_eq(self.dest.active_tx, Some(self.tx_id))
        {
            return Err(MoveKernelError::TxMismatch);
        }
        self.decision = CoordinatorDecision::Commit;
        self.dest.lease_holder = new_dest_writer;
        Ok(())
    }

    /// Phase 2b (`Commit Destination`): activate `dest.mode = Active` after `decision == Commit`
    /// and ONLY while `source.mode` is `PreparingMove` or `MovedOut` (NEVER `Active`!).
    ///
    /// Monotonically bumps `dest.lease_epoch`, binds `dest.lease_holder = new_dest_writer`
    /// with `dest.lease_valid = true`, and preserves exact `expected_rev` and `expected_digest`.
    /// Idempotent if `dest` is already `Active` under `tx_id`.
    pub fn commit_dest(
        &mut self,
        new_dest_writer: WriterId,
    ) -> (res: Result<LeaseEpoch, MoveKernelError>)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            !(final(self).source.mode.permits_mutation_spec()
                && final(self).dest.mode.permits_mutation_spec()),
            res.is_err() ==> *final(self) == *old(self),
            final(self).source.lease_epoch == old(self).source.lease_epoch,
            final(self).dest.lease_epoch.0 >= old(self).dest.lease_epoch.0,
            // Rejections
            old(self).decision == CoordinatorDecision::Abort ==>
                res == Err::<LeaseEpoch, MoveKernelError>(MoveKernelError::AbortAlreadyDecided),
            old(self).decision == CoordinatorDecision::Pending ==>
                res == Err::<LeaseEpoch, MoveKernelError>(MoveKernelError::InvalidPhaseTransition),
            // Idempotent no-op retry branch
            (old(self).decision == CoordinatorDecision::Commit
                && old(self).dest.mode == NodeMoveMode::Active
                && old(self).dest.active_tx == Some(old(self).tx_id)) ==> (
                res == Ok::<LeaseEpoch, MoveKernelError>(old(self).dest.lease_epoch)
                && *final(self) == *old(self)
            ),
            // Fresh activation branch
            (old(self).decision == CoordinatorDecision::Commit
                && old(self).dest.mode == NodeMoveMode::PreparedInbound
                && old(self).dest.lease_epoch.0 < u64::MAX) ==> (
                res == Ok::<LeaseEpoch, MoveKernelError>(
                    LeaseEpoch((old(self).dest.lease_epoch.0 + 1) as u64)
                )
                && final(self).dest.mode == NodeMoveMode::Active
                && final(self).dest.lease_valid
                && final(self).dest.lease_holder == new_dest_writer
                && final(self).dest.lease_epoch.0 == old(self).dest.lease_epoch.0 + 1
                && final(self).dest.rev == old(self).expected_rev
                && final(self).dest.snapshot_digest == old(self).expected_digest
                && final(self).dest.active_tx == Some(old(self).tx_id)
                && !final(self).source.mode.permits_mutation_spec()
                && final(self).source == old(self).source
                && final(self).decision == CoordinatorDecision::Commit
            ),
            (old(self).decision == CoordinatorDecision::Commit
                && old(self).dest.mode == NodeMoveMode::PreparedInbound
                && old(self).dest.lease_epoch.0 == u64::MAX) ==>
                res == Err::<LeaseEpoch, MoveKernelError>(MoveKernelError::CounterOverflow),
            // Monotonic lease fencing property (Theorem 3)
            res.is_ok() ==> (
                final(self).decision == CoordinatorDecision::Commit
                && final(self).dest.mode == NodeMoveMode::Active
                && final(self).dest.active_tx == Some(final(self).tx_id)
                && res.unwrap() == final(self).dest.lease_epoch
                && (*final(self) == *old(self)
                    || final(self).dest.lease_epoch.0 > old(self).dest.lease_epoch.0)
            ),
    {
        if self.decision == CoordinatorDecision::Abort {
            return Err(MoveKernelError::AbortAlreadyDecided);
        }
        if self.decision != CoordinatorDecision::Commit {
            return Err(MoveKernelError::InvalidPhaseTransition);
        }
        if self.source.mode.permits_mutation()
            || (self.source.mode != NodeMoveMode::PreparingMove
                && self.source.mode != NodeMoveMode::MovedOut)
        {
            return Err(MoveKernelError::SplitBrainBlocked);
        }
        if self.dest.mode == NodeMoveMode::Active {
            if !opt_tx_eq(self.dest.active_tx, Some(self.tx_id)) {
                return Err(MoveKernelError::TxMismatch);
            }
            return Ok(self.dest.lease_epoch);
        }
        if self.dest.mode != NodeMoveMode::PreparedInbound {
            return Err(MoveKernelError::InvalidPhaseTransition);
        }
        if !opt_tx_eq(self.dest.active_tx, Some(self.tx_id)) {
            return Err(MoveKernelError::TxMismatch);
        }
        if self.dest.rev != self.expected_rev {
            return Err(MoveKernelError::RevisionMismatch);
        }
        if self.dest.snapshot_digest != self.expected_digest {
            return Err(MoveKernelError::DigestMismatch);
        }
        let next_epoch = match self.dest.lease_epoch.checked_next() {
            Ok(ep) => ep,
            Err(e) => return Err(e),
        };
        self.dest.mode = NodeMoveMode::Active;
        self.dest.lease_epoch = next_epoch;
        self.dest.lease_holder = new_dest_writer;
        self.dest.lease_valid = true;
        Ok(next_epoch)
    }

    /// Phase 2c (`Finalize Source MovedOut`): after `decision == Commit` and `dest.mode == Active`,
    /// transition `source.mode = MovedOut` (`lease_valid = false` permanently).
    ///
    /// Idempotent if `source.mode` is already `MovedOut`.
    pub fn finalize_source_moved_out(&mut self) -> (res: Result<(), MoveKernelError>)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            !(final(self).source.mode.permits_mutation_spec()
                && final(self).dest.mode.permits_mutation_spec()),
            res.is_err() ==> *final(self) == *old(self),
            final(self).source.lease_epoch == old(self).source.lease_epoch,
            final(self).dest.lease_epoch == old(self).dest.lease_epoch,
            // Rejections
            old(self).decision == CoordinatorDecision::Abort ==>
                res == Err::<(), MoveKernelError>(MoveKernelError::AbortAlreadyDecided),
            old(self).decision == CoordinatorDecision::Pending ==>
                res == Err::<(), MoveKernelError>(MoveKernelError::InvalidPhaseTransition),
            (old(self).decision == CoordinatorDecision::Commit
                && old(self).dest.mode != NodeMoveMode::Active) ==>
                res == Err::<(), MoveKernelError>(MoveKernelError::InvalidPhaseTransition),
            // Idempotent no-op retry branch
            (old(self).decision == CoordinatorDecision::Commit
                && old(self).dest.mode == NodeMoveMode::Active
                && old(self).source.mode == NodeMoveMode::MovedOut) ==> (
                res == Ok::<(), MoveKernelError>(())
                && *final(self) == *old(self)
            ),
            // Fresh finalization branch
            (old(self).decision == CoordinatorDecision::Commit
                && old(self).dest.mode == NodeMoveMode::Active
                && old(self).source.mode == NodeMoveMode::PreparingMove) ==> (
                res == Ok::<(), MoveKernelError>(())
                && final(self).source.mode == NodeMoveMode::MovedOut
                && !final(self).source.lease_valid
                && !final(self).source.mode.permits_mutation_spec()
                && final(self).source.rev == old(self).source.rev
                && final(self).source.snapshot_digest == old(self).source.snapshot_digest
                && final(self).dest == old(self).dest
                && final(self).decision == CoordinatorDecision::Commit
            ),
    {
        if self.decision == CoordinatorDecision::Abort {
            return Err(MoveKernelError::AbortAlreadyDecided);
        }
        if self.decision != CoordinatorDecision::Commit {
            return Err(MoveKernelError::InvalidPhaseTransition);
        }
        if self.dest.mode != NodeMoveMode::Active {
            return Err(MoveKernelError::InvalidPhaseTransition);
        }
        if self.source.mode == NodeMoveMode::MovedOut {
            if !opt_tx_eq(self.source.active_tx, Some(self.tx_id)) {
                return Err(MoveKernelError::TxMismatch);
            }
            return Ok(());
        }
        if self.source.mode != NodeMoveMode::PreparingMove {
            return Err(MoveKernelError::InvalidPhaseTransition);
        }
        if !opt_tx_eq(self.source.active_tx, Some(self.tx_id)) {
            return Err(MoveKernelError::TxMismatch);
        }
        self.source.mode = NodeMoveMode::MovedOut;
        self.source.lease_valid = false;
        Ok(())
    }

    /// Conservative 2PC abort / crash recovery: permitted ONLY if `decision != Commit` AND
    /// `dest.mode != Active`.
    ///
    /// Sets `decision = Abort`, transitions `dest.mode = AbortedInbound` (`lease_valid = false`),
    /// and restores `source.mode = Active` with a strictly bumped `source.lease_epoch` so any
    /// pre-move writer epoch remains fenced out. Idempotent if `decision == Abort`.
    pub fn decide_and_abort(
        &mut self,
        restored_writer: WriterId,
    ) -> (res: Result<LeaseEpoch, MoveKernelError>)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            !(final(self).source.mode.permits_mutation_spec()
                && final(self).dest.mode.permits_mutation_spec()),
            res.is_err() ==> *final(self) == *old(self),
            final(self).source.lease_epoch.0 >= old(self).source.lease_epoch.0,
            final(self).dest.lease_epoch == old(self).dest.lease_epoch,
            // Refusal after Commit / destination activation (blocks split-brain)
            old(self).decision == CoordinatorDecision::Commit ==>
                res == Err::<LeaseEpoch, MoveKernelError>(MoveKernelError::CommitAlreadyDecided),
            old(self).dest.mode == NodeMoveMode::Active ==> res.is_err(),
            // Idempotent no-op retry branch
            old(self).decision == CoordinatorDecision::Abort ==> (
                res == Ok::<LeaseEpoch, MoveKernelError>(old(self).source.lease_epoch)
                && *final(self) == *old(self)
            ),
            // Fresh conservative abort branch
            (old(self).decision == CoordinatorDecision::Pending
                && old(self).source.lease_epoch.0 < u64::MAX) ==> (
                res == Ok::<LeaseEpoch, MoveKernelError>(
                    LeaseEpoch((old(self).source.lease_epoch.0 + 1) as u64)
                )
                && final(self).decision == CoordinatorDecision::Abort
                && final(self).dest.mode == NodeMoveMode::AbortedInbound
                && !final(self).dest.lease_valid
                && !final(self).dest.mode.permits_mutation_spec()
                && final(self).source.mode == NodeMoveMode::Active
                && final(self).source.lease_valid
                && final(self).source.lease_holder == restored_writer
                && final(self).source.lease_epoch.0 == old(self).source.lease_epoch.0 + 1
                && final(self).source.active_tx.is_none()
                && final(self).source.target_dest.is_none()
                && final(self).source.rev == old(self).expected_rev
                && final(self).source.snapshot_digest == old(self).expected_digest
            ),
            (old(self).decision == CoordinatorDecision::Pending
                && old(self).source.lease_epoch.0 == u64::MAX) ==>
                res == Err::<LeaseEpoch, MoveKernelError>(MoveKernelError::CounterOverflow),
            // Monotonic lease fencing property (Theorem 3)
            res.is_ok() ==> (
                *final(self) == *old(self)
                || final(self).source.lease_epoch.0 > old(self).source.lease_epoch.0
            ),
    {
        if self.decision == CoordinatorDecision::Abort {
            return Ok(self.source.lease_epoch);
        }
        if self.decision == CoordinatorDecision::Commit {
            return Err(MoveKernelError::CommitAlreadyDecided);
        }
        if self.dest.mode == NodeMoveMode::Active {
            return Err(MoveKernelError::SplitBrainBlocked);
        }
        let next_epoch = match self.source.lease_epoch.checked_next() {
            Ok(ep) => ep,
            Err(e) => return Err(e),
        };
        self.decision = CoordinatorDecision::Abort;
        self.dest.mode = NodeMoveMode::AbortedInbound;
        self.dest.lease_valid = false;
        self.source.mode = NodeMoveMode::Active;
        self.source.lease_epoch = next_epoch;
        self.source.lease_holder = restored_writer;
        self.source.lease_valid = true;
        self.source.active_tx = None;
        self.source.target_dest = None;
        Ok(next_epoch)
    }
}

/// Top-level verified 2PC session move initializer delegating to `Move2pcMachine::init_move`.
pub fn init_move(
    tx_id: MoveTxId,
    source: SourceNodeState,
    dest_node_id: NodeId,
    initial_dest_epoch: LeaseEpoch,
) -> (res: Result<Move2pcMachine, MoveKernelError>)
    ensures
        tx_id.0 == 0 ==>
            res == Err::<Move2pcMachine, MoveKernelError>(MoveKernelError::TxMismatch),
        (tx_id.0 > 0 && source.node_id == dest_node_id) ==>
            res == Err::<Move2pcMachine, MoveKernelError>(MoveKernelError::DistinctNodesRequired),
        (tx_id.0 > 0 && source.node_id != dest_node_id && source.mode != NodeMoveMode::Active) ==>
            res == Err::<Move2pcMachine, MoveKernelError>(MoveKernelError::SourceNotActive),
        (tx_id.0 > 0
            && source.node_id != dest_node_id
            && source.mode == NodeMoveMode::Active
            && source.active_tx.is_some()) ==>
            res == Err::<Move2pcMachine, MoveKernelError>(MoveKernelError::TxMismatch),
        res.is_ok() <==> (
            tx_id.0 > 0
            && source.node_id != dest_node_id
            && source.mode == NodeMoveMode::Active
            && source.active_tx.is_none()
        ),
        res.is_ok() ==> (
            res.unwrap().inv()
            && !(res.unwrap().source.mode.permits_mutation_spec()
                && res.unwrap().dest.mode.permits_mutation_spec())
            && res.unwrap().tx_id == tx_id
            && res.unwrap().expected_rev == source.rev
            && res.unwrap().expected_digest == source.snapshot_digest
            && res.unwrap().decision == CoordinatorDecision::Pending
            && res.unwrap().source == source
            && res.unwrap().dest.node_id == dest_node_id
            && res.unwrap().dest.mode == NodeMoveMode::Unallocated
            && res.unwrap().dest.lease_epoch == initial_dest_epoch
            && !res.unwrap().dest.lease_valid
            && res.unwrap().dest.active_tx.is_none()
            && res.unwrap().dest.source_node == Some(source.node_id)
        ),
{
    Move2pcMachine::init_move(tx_id, source, dest_node_id, initial_dest_epoch)
}

} // verus!
