use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::std_specs::cmp::PartialEqSpecImpl;

verus! {

/// Typed error surface for the Two-Phase Session Move (`2PC`) protocol kernel (RFC-0001 §4.4 Slot 4).
#[derive(Debug, Clone, Copy)]
pub enum MoveKernelError {
    /// Source and destination node IDs must be distinct.
    DistinctNodesRequired,
    /// Source node must be in `NodeMoveMode::Active` to initiate a session move.
    SourceNotActive,
    /// Source node lease fence check failed (invalid lease, wrong writer, or stale epoch).
    StaleSourceFence,
    /// Destination node lease fence check failed (invalid lease, wrong writer, or stale epoch).
    StaleDestFence,
    /// Staged or observed session revision did not match expected revision.
    RevisionMismatch,
    /// Staged or observed snapshot digest did not match expected 256-bit payload digest.
    DigestMismatch,
    /// Transaction ID was zero, already occupied, or mismatched the active transaction.
    TxMismatch,
    /// Attempted an out-of-order or disallowed 2PC phase transition.
    InvalidPhaseTransition,
    /// Operation blocked to prevent dual-active split-brain or writes in a non-mutable mode.
    SplitBrainBlocked,
    /// Coordinator has already durably decided `Commit`; conflicting abort or transition rejected.
    CommitAlreadyDecided,
    /// Coordinator has already durably decided `Abort`; conflicting commit or prepare rejected.
    AbortAlreadyDecided,
    /// Checked non-wrapping `u64` counter reached `u64::MAX`.
    CounterOverflow,
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for MoveKernelError {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for MoveKernelError {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (MoveKernelError::DistinctNodesRequired, MoveKernelError::DistinctNodesRequired) => true,
            (MoveKernelError::SourceNotActive, MoveKernelError::SourceNotActive) => true,
            (MoveKernelError::StaleSourceFence, MoveKernelError::StaleSourceFence) => true,
            (MoveKernelError::StaleDestFence, MoveKernelError::StaleDestFence) => true,
            (MoveKernelError::RevisionMismatch, MoveKernelError::RevisionMismatch) => true,
            (MoveKernelError::DigestMismatch, MoveKernelError::DigestMismatch) => true,
            (MoveKernelError::TxMismatch, MoveKernelError::TxMismatch) => true,
            (MoveKernelError::InvalidPhaseTransition, MoveKernelError::InvalidPhaseTransition) => true,
            (MoveKernelError::SplitBrainBlocked, MoveKernelError::SplitBrainBlocked) => true,
            (MoveKernelError::CommitAlreadyDecided, MoveKernelError::CommitAlreadyDecided) => true,
            (MoveKernelError::AbortAlreadyDecided, MoveKernelError::AbortAlreadyDecided) => true,
            (MoveKernelError::CounterOverflow, MoveKernelError::CounterOverflow) => true,
            _ => false,
        }
    }
}

impl Eq for MoveKernelError {}

/// Per-node session residency and 2PC move state (RFC-0001 §4.4 Slot 4).
#[derive(Debug, Clone, Copy)]
pub enum NodeMoveMode {
    /// Node holds the authoritative mutable session replica.
    Active,
    /// Source node is fenced for outbound 2PC move preparation; mutations blocked.
    PreparingMove,
    /// Source node has permanently transferred authority to destination; mutations blocked.
    MovedOut,
    /// Destination node does not yet hold staged inbound session state; mutations blocked.
    Unallocated,
    /// Destination node holds staged inbound snapshot awaiting coordinator commit; mutations blocked.
    PreparedInbound,
    /// Destination node aborted inbound staging during 2PC rollback; mutations blocked.
    AbortedInbound,
}

impl NodeMoveMode {
    /// Pure specification of whether mutations are permitted on a node in `self`.
    /// Returns `true` ONLY for `NodeMoveMode::Active`.
    pub open spec fn permits_mutation_spec(self) -> bool {
        self == NodeMoveMode::Active
    }

    /// Checked runtime predicate: returns `true` ONLY for `NodeMoveMode::Active`.
    /// Both `PreparingMove` and `MovedOut` on source, and `Unallocated`, `PreparedInbound`,
    /// and `AbortedInbound` on destination return `false`.
    pub fn permits_mutation(self) -> (res: bool)
        ensures
            res == self.permits_mutation_spec(),
    {
        match self {
            NodeMoveMode::Active => true,
            NodeMoveMode::PreparingMove
            | NodeMoveMode::MovedOut
            | NodeMoveMode::Unallocated
            | NodeMoveMode::PreparedInbound
            | NodeMoveMode::AbortedInbound => false,
        }
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for NodeMoveMode {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for NodeMoveMode {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (NodeMoveMode::Active, NodeMoveMode::Active) => true,
            (NodeMoveMode::PreparingMove, NodeMoveMode::PreparingMove) => true,
            (NodeMoveMode::MovedOut, NodeMoveMode::MovedOut) => true,
            (NodeMoveMode::Unallocated, NodeMoveMode::Unallocated) => true,
            (NodeMoveMode::PreparedInbound, NodeMoveMode::PreparedInbound) => true,
            (NodeMoveMode::AbortedInbound, NodeMoveMode::AbortedInbound) => true,
            _ => false,
        }
    }
}

impl Eq for NodeMoveMode {}

/// 256-bit cryptographic snapshot payload digest wrapper (`[u8; 32]`).
#[derive(Debug, Clone, Copy)]
pub struct PayloadDigest256(pub [u8; 32]);

impl PayloadDigest256 {
    pub const fn new(bytes: [u8; 32]) -> (res: Self)
        ensures
            res == PayloadDigest256(bytes),
    {
        PayloadDigest256(bytes)
    }

    pub fn zero() -> (res: Self)
        ensures
            forall|i: int| 0 <= i < 32 ==> res.0@[i] == 0u8,
    {
        PayloadDigest256([0u8; 32])
    }

    pub fn from_fill(byte: u8) -> (res: Self)
        ensures
            forall|i: int| 0 <= i < 32 ==> res.0@[i] == byte,
    {
        PayloadDigest256([byte; 32])
    }

    pub fn as_bytes(&self) -> (res: &[u8; 32])
        ensures
            *res == self.0,
    {
        &self.0
    }

    pub fn equals(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        let mut idx: usize = 0;
        while idx < 32
            invariant
                0 <= idx <= 32,
                forall|k: int| 0 <= k < (idx as int) ==> self.0@[k] == other.0@[k],
            decreases 32 - idx,
        {
            if self.0[idx] != other.0[idx] {
                assert(self.0@[idx as int] != other.0@[idx as int]);
                return false;
            }
            idx = idx + 1;
        }
        proof {
            assert forall|k: int| 0 <= k < 32 implies self.0[k] == other.0[k] by {
                assert(self.0@[k] == other.0@[k]);
            };
            assert(self.0 =~= other.0);
        }
        true
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for PayloadDigest256 {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for PayloadDigest256 {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        self.equals(other)
    }
}

impl Eq for PayloadDigest256 {}

} // verus!

macro_rules! define_checked_u64_wrapper {
    ($(#[$meta:meta])* $name:ident) => {
        verus! {
            $(#[$meta])*
            #[derive(Debug, Clone, Copy)]
            pub struct $name(pub u64);

            impl $name {
                pub const fn new(raw: u64) -> (res: Self)
                    ensures
                        res == $name(raw),
                {
                    $name(raw)
                }

                pub const fn as_u64(self) -> (res: u64)
                    ensures
                        res == self.0,
                {
                    self.0
                }

                /// Checked non-wrapping increment (`+1`), returning `Err(MoveKernelError::CounterOverflow)` at `u64::MAX`.
                pub fn checked_next(self) -> (res: Result<Self, MoveKernelError>)
                    ensures
                        self.0 == u64::MAX ==> res == Err::<Self, MoveKernelError>(MoveKernelError::CounterOverflow),
                        self.0 < u64::MAX ==> res == Ok::<Self, MoveKernelError>($name((self.0 + 1) as u64)),
                {
                    if self.0 == u64::MAX {
                        Err(MoveKernelError::CounterOverflow)
                    } else {
                        Ok($name(self.0 + 1))
                    }
                }
            }

            #[cfg(verus_only)]
            impl PartialEqSpecImpl for $name {
                open spec fn obeys_eq_spec() -> bool {
                    true
                }

                open spec fn eq_spec(&self, other: &Self) -> bool {
                    *self == *other
                }
            }

            impl PartialEq for $name {
                fn eq(&self, other: &Self) -> (res: bool)
                    ensures
                        res == (*self == *other),
                {
                    self.0 == other.0
                }
            }

            impl Eq for $name {}
        }
    };
}

define_checked_u64_wrapper!(
    /// Durable 2PC session move transaction identifier (`tx_id > 0`).
    MoveTxId
);

define_checked_u64_wrapper!(
    /// Storage authority node identifier.
    NodeId
);

define_checked_u64_wrapper!(
    /// Monotonic session revision counter checked by transactional CAS.
    SessionRev
);

define_checked_u64_wrapper!(
    /// Monotonic fencing lease epoch counter on a storage node.
    LeaseEpoch
);

define_checked_u64_wrapper!(
    /// Session writer principal identifier bound to an active node lease.
    WriterId
);
