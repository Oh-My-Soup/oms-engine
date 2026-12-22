use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::std_specs::cmp::PartialEqSpecImpl;

verus! {

/// Typed error surface returned by all verified `oms-kernel` state transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelError {
    /// Checked non-wrapping ID, epoch, or revision counter reached `u64::MAX`.
    IdExhausted,
    /// Attempted a state transition disallowed by the protocol state machine.
    InvalidStateTransition,
    /// Attempted to record a second canonical outcome after `EffectState::Recorded`.
    AlreadyRecorded,
    /// Error outcome had an empty error code or empty error message.
    EmptyErrorPayload,
    /// Native provider correlation IDs were missing or duplicated under strict correlation policy.
    MalformedNativeCorrelation,
    /// Call index was outside the batch bounds.
    CallIndexOutOfBounds,
    /// Claiming `Denied`/`Cancelled` after `DispatchCommitted` requires authoritative proof of non-execution.
    MissingNonExecutionProof,
    /// Queue item index was outside the queue bounds.
    QueueItemOutOfBounds,
    /// FIFO monotonicity is frozen due to an earlier deferred/restored batch; later items cannot leapfrog.
    FifoOrderFrozen,
    /// Live-steering continuation was invalidated due to `Uncertain` ack and cannot be reused.
    ContinuationInvalidated,
    /// Operation requires an active in-flight queue item.
    QueueItemNotActive,
    /// Scheduler operation index was outside bounds.
    ScheduleIndexOutOfBounds,
    /// Operation is not eligible to run according to the scheduling frontier.
    OperationNotEligible,
    /// Requested capabilities exceed effective authority (`requested ⊈ G_effective`).
    CapabilityDenied,
    /// Parent capability set does not hold `Delegate` permission.
    DelegationDenied,
    /// Delegated child requested capabilities broader than parent (non-amplification violation).
    AuthorityAmplification,
    /// Prior approval binding failed dispatch-time or post-middleware revalidation (TOCTOU protection).
    ApprovalInvalidated,
    /// Approval was minted by an untrusted channel (e.g., ordinary frontend extension).
    UntrustedApprovalChannel,
    /// Arena parent index is out of bounds (`parent >= new_idx`).
    InvalidParentIndex,
    /// Session lease is invalid, held by another writer, or has a mismatched `LeaseEpoch`.
    StaleLeaseFence,
    /// Observed session revision did not match expected CAS revision.
    RevisionMismatch,
    /// Session move state does not permit mutation.
    SessionMoveBlocksMutation,
    /// Compaction source revision is stale relative to current arena revision.
    StaleSourceRevision,
    /// No valid compaction cut satisfies `5 * retained_cost <= 4 * context_limit` without breaking constraints.
    CompactionBudgetInfeasible,
    /// Branch entry list was empty or invalid.
    EmptyBranch,
    /// Retry controller has neither remaining budget nor unattempted candidates.
    RetryBudgetExhausted,
    /// Candidate universe must be non-empty.
    EmptyCandidateUniverse,
    /// Candidate index is out of bounds.
    InvalidCandidateIndex,
}

/// 256-bit immutable cryptographic digest (e.g., SHA-256) represented as four `u64` words.
///
/// Used by `oms-kernel` to bind finalized operations, frozen rendered prompt contributions,
/// module artifacts, and payloads without embedding unverified byte blobs inside kernel state.
#[derive(Debug, Clone, Copy)]
pub struct Digest256 {
    pub w0: u64,
    pub w1: u64,
    pub w2: u64,
    pub w3: u64,
}

impl Digest256 {
    pub const fn new(w0: u64, w1: u64, w2: u64, w3: u64) -> (res: Self)
        ensures
            res == (Digest256 { w0, w1, w2, w3 }),
    {
        Digest256 { w0, w1, w2, w3 }
    }

    pub const fn zero() -> (res: Self)
        ensures
            res == (Digest256 { w0: 0, w1: 0, w2: 0, w3: 0 }),
    {
        Digest256 { w0: 0, w1: 0, w2: 0, w3: 0 }
    }

    pub const fn from_u64(v: u64) -> (res: Self)
        ensures
            res == (Digest256 { w0: v, w1: 0, w2: 0, w3: 0 }),
    {
        Digest256 { w0: v, w1: 0, w2: 0, w3: 0 }
    }

    /// Construct a `Digest256` from a 32-byte big-endian digest buffer.
    pub fn from_bytes(bytes: &[u8; 32]) -> (res: Self) {
        let w0 = ((bytes[0] as u64) << 56)
            | ((bytes[1] as u64) << 48)
            | ((bytes[2] as u64) << 40)
            | ((bytes[3] as u64) << 32)
            | ((bytes[4] as u64) << 24)
            | ((bytes[5] as u64) << 16)
            | ((bytes[6] as u64) << 8)
            | (bytes[7] as u64);
        let w1 = ((bytes[8] as u64) << 56)
            | ((bytes[9] as u64) << 48)
            | ((bytes[10] as u64) << 40)
            | ((bytes[11] as u64) << 32)
            | ((bytes[12] as u64) << 24)
            | ((bytes[13] as u64) << 16)
            | ((bytes[14] as u64) << 8)
            | (bytes[15] as u64);
        let w2 = ((bytes[16] as u64) << 56)
            | ((bytes[17] as u64) << 48)
            | ((bytes[18] as u64) << 40)
            | ((bytes[19] as u64) << 32)
            | ((bytes[20] as u64) << 24)
            | ((bytes[21] as u64) << 16)
            | ((bytes[22] as u64) << 8)
            | (bytes[23] as u64);
        let w3 = ((bytes[24] as u64) << 56)
            | ((bytes[25] as u64) << 48)
            | ((bytes[26] as u64) << 40)
            | ((bytes[27] as u64) << 32)
            | ((bytes[28] as u64) << 24)
            | ((bytes[29] as u64) << 16)
            | ((bytes[30] as u64) << 8)
            | (bytes[31] as u64);
        Digest256 { w0, w1, w2, w3 }
    }

    pub fn equals(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        self.w0 == other.w0 && self.w1 == other.w1 && self.w2 == other.w2 && self.w3 == other.w3
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for Digest256 {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for Digest256 {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        self.equals(other)
    }
}

impl Eq for Digest256 {}

/// Core checked non-wrapping monotonic ID counter.
///
/// Guarantees:
/// - Allocated IDs are strictly increasing (`forall i < j: allocated[i] < allocated[j]`),
///   so no ID is ever reused or wrapped.
/// - Every previously allocated ID is strictly less than `self.next`.
/// - When `self.next == u64::MAX`, `allocate` returns `Err(KernelError::IdExhausted)` without
///   mutating state.
#[derive(Clone)]
pub struct CheckedIdCounter {
    next: u64,
    #[allow(dead_code, reason = "only the proofs read this field")]
    allocated: Ghost<Seq<u64>>,
}

impl CheckedIdCounter {
    pub closed spec fn well_formed(&self) -> bool {
        &&& forall|i: int|
            0 <= i < self.allocated@.len() ==> #[trigger] self.allocated@[i] < self.next
        &&& forall|i: int, j: int|
            0 <= i < j < self.allocated@.len() ==> self.allocated@[i] < self.allocated@[j]
    }

    pub closed spec fn allocated_spec(&self) -> Seq<u64> {
        self.allocated@
    }

    pub closed spec fn next_spec(&self) -> u64 {
        self.next
    }

    /// Creates a new checked counter starting at `start` (typically `1`).
    pub fn new(start: u64) -> (res: Self)
        ensures
            res.well_formed(),
            res.next_spec() == start,
            res.allocated_spec() == Seq::<u64>::empty(),
    {
        CheckedIdCounter {
            next: start,
            allocated: Ghost(Seq::empty()),
        }
    }

    /// Creates a counter starting at `1`.
    pub fn starting_at_one() -> (res: Self)
        ensures
            res.well_formed(),
            res.next_spec() == 1,
            res.allocated_spec() == Seq::<u64>::empty(),
    {
        Self::new(1)
    }

    /// Returns the next ID that will be allocated (or `u64::MAX` when exhausted).
    pub fn peek_next(&self) -> (res: u64)
        ensures
            res == self.next_spec(),
    {
        self.next
    }

    /// Allocates the next strictly increasing non-wrapping `u64` identifier.
    ///
    /// Returns `Err(KernelError::IdExhausted)` when `self.next == u64::MAX`.
    pub fn allocate(&mut self) -> (res: Result<u64, KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            old(self).next_spec() == u64::MAX ==> (
                res == Err::<u64, KernelError>(KernelError::IdExhausted)
                && final(self).next_spec() == old(self).next_spec()
                && final(self).allocated_spec() == old(self).allocated_spec()
            ),
            old(self).next_spec() < u64::MAX ==> (
                res == Ok::<u64, KernelError>(old(self).next_spec())
                && final(self).next_spec() == (old(self).next_spec() + 1) as u64
                && final(self).allocated_spec() == old(self).allocated_spec().push(old(self).next_spec())
                && forall|i: int|
                    0 <= i < old(self).allocated_spec().len() ==>
                        #[trigger] old(self).allocated_spec()[i] < old(self).next_spec()
            ),
    {
        if self.next == u64::MAX {
            Err(KernelError::IdExhausted)
        } else {
            let id = self.next;
            self.next = id + 1;
            proof {
                let old_alloc = self.allocated@;
                let new_alloc = old_alloc.push(id);
                assert forall|i: int| 0 <= i < new_alloc.len() implies #[trigger] new_alloc[i] < self.next by {
                    if i < old_alloc.len() {
                        assert(old_alloc[i] < id);
                    }
                };
                assert forall|i: int, j: int|
                    0 <= i < j < new_alloc.len() implies new_alloc[i] < new_alloc[j]
                by {
                    if j < old_alloc.len() {
                        assert(old_alloc[i] < old_alloc[j]);
                    } else {
                        assert(j == old_alloc.len());
                        assert(old_alloc[i] < id);
                    }
                };
                self.allocated = Ghost(new_alloc);
            }
            Ok(id)
        }
    }
}

/// Proof that any sequence of allocations from a `CheckedIdCounter` never duplicates an ID.
pub proof fn lemma_allocated_ids_pairwise_distinct(counter: &CheckedIdCounter, i: int, j: int)
    requires
        counter.well_formed(),
        0 <= i < counter.allocated_spec().len(),
        0 <= j < counter.allocated_spec().len(),
        i != j,
    ensures
        counter.allocated_spec()[i] != counter.allocated_spec()[j],
{
    if i < j {
        assert(counter.allocated_spec()[i] < counter.allocated_spec()[j]);
    } else {
        assert(counter.allocated_spec()[j] < counter.allocated_spec()[i]);
    }
}

} // verus!

macro_rules! define_typed_id {
    ($(#[$meta:meta])* $name:ident, $alloc_name:ident) => {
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

                /// Checked non-wrapping increment (`+1`), returning `Err(KernelError::IdExhausted)` at `u64::MAX`.
                pub fn checked_next(self) -> (res: Result<Self, KernelError>)
                    ensures
                        self.0 == u64::MAX ==> res == Err::<Self, KernelError>(KernelError::IdExhausted),
                        self.0 < u64::MAX ==> res == Ok::<Self, KernelError>($name((self.0 + 1) as u64)),
                {
                    if self.0 == u64::MAX {
                        Err(KernelError::IdExhausted)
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

            /// Checked non-wrapping monotonic allocator for `$name`.
            #[derive(Clone)]
            pub struct $alloc_name {
                inner: CheckedIdCounter,
            }

            impl $alloc_name {
                pub closed spec fn well_formed(&self) -> bool {
                    self.inner.well_formed()
                }

                pub closed spec fn next_raw(&self) -> u64 {
                    self.inner.next_spec()
                }

                pub closed spec fn allocated_raw(&self) -> Seq<u64> {
                    self.inner.allocated_spec()
                }

                pub fn new(start: u64) -> (res: Self)
                    ensures
                        res.well_formed(),
                        res.next_raw() == start,
                        res.allocated_raw() == Seq::<u64>::empty(),
                {
                    $alloc_name {
                        inner: CheckedIdCounter::new(start),
                    }
                }

                pub fn starting_at_one() -> (res: Self)
                    ensures
                        res.well_formed(),
                        res.next_raw() == 1,
                        res.allocated_raw() == Seq::<u64>::empty(),
                {
                    Self::new(1)
                }

                pub fn peek_next(&self) -> (res: $name)
                    ensures
                        res == $name(self.next_raw()),
                {
                    $name(self.inner.peek_next())
                }

                /// Allocates the next unique, strictly increasing `$name`.
                /// Returns `Err(KernelError::IdExhausted)` at `u64::MAX`.
                pub fn allocate(&mut self) -> (res: Result<$name, KernelError>)
                    requires
                        old(self).well_formed(),
                    ensures
                        final(self).well_formed(),
                        old(self).next_raw() == u64::MAX ==> (
                            res == Err::<$name, KernelError>(KernelError::IdExhausted)
                            && final(self).next_raw() == old(self).next_raw()
                            && final(self).allocated_raw() == old(self).allocated_raw()
                        ),
                        old(self).next_raw() < u64::MAX ==> (
                            res == Ok::<$name, KernelError>($name(old(self).next_raw()))
                            && final(self).next_raw() == (old(self).next_raw() + 1) as u64
                            && final(self).allocated_raw() == old(self).allocated_raw().push(old(self).next_raw())
                            && forall|i: int|
                                0 <= i < old(self).allocated_raw().len() ==>
                                    #[trigger] old(self).allocated_raw()[i] < old(self).next_raw()
                        ),
                {
                    match self.inner.allocate() {
                        Ok(raw) => Ok($name(raw)),
                        Err(e) => Err(e),
                    }
                }
            }
        }
    };
}

// ---------------------------------------------------------------------------
// RFC-0001 §2.2 Core Non-Interchangeable Typed Identifiers (all 15 required)
// ---------------------------------------------------------------------------

define_typed_id!(
    /// Unique identifier for an OMS engine instance.
    EngineId,
    EngineIdAllocator
);
define_typed_id!(
    /// Unique identifier for a session.
    SessionId,
    SessionIdAllocator
);
define_typed_id!(
    /// Unique identifier for a conversation branch within a session arena.
    BranchId,
    BranchIdAllocator
);
define_typed_id!(
    /// Unique identifier for a turn execution run.
    RunId,
    RunIdAllocator
);
define_typed_id!(
    /// Unique identifier for a conversational turn.
    TurnId,
    TurnIdAllocator
);
define_typed_id!(
    /// Unique identifier for a provider or tool dispatch attempt.
    AttemptId,
    AttemptIdAllocator
);
define_typed_id!(
    /// Unique identifier for a tool call batch within a turn.
    BatchId,
    BatchIdAllocator
);
define_typed_id!(
    /// Internal OMS logical call identifier (journal primary key; distinct from provider wire IDs).
    LogicalCallId,
    LogicalCallIdAllocator
);
define_typed_id!(
    /// Unique identifier for a single external effect lifecycle record.
    EffectId,
    EffectIdAllocator
);
define_typed_id!(
    /// Monotonic lease epoch fencing stale session writers at both broker dispatch and storage commit.
    LeaseEpoch,
    LeaseEpochAllocator
);
define_typed_id!(
    /// Monotonic policy epoch invalidating stale approvals upon policy changes.
    PolicyEpoch,
    PolicyEpochAllocator
);
define_typed_id!(
    /// Monotonic capability epoch invalidating stale approvals upon grant/revocation changes.
    CapabilityEpoch,
    CapabilityEpochAllocator
);
define_typed_id!(
    /// Unique identifier for a spawned module process or component instance.
    ModuleInstanceId,
    ModuleInstanceIdAllocator
);
define_typed_id!(
    /// Monotonic RPC/provider connection epoch rejecting stale post-restart frames/continuations.
    ConnectionEpoch,
    ConnectionEpochAllocator
);
define_typed_id!(
    /// Monotonic session revision checked by transactional fencing CAS.
    Revision,
    RevisionAllocator
);

// ---------------------------------------------------------------------------
// Supporting Domain Identifiers (used across authority, turn, queue, session, retry)
// ---------------------------------------------------------------------------

define_typed_id!(
    /// Stable identifier for a registered tool.
    ToolId,
    ToolIdAllocator
);
define_typed_id!(
    /// Stable identifier for a resolved concrete resource (e.g., canonical directory/file/endpoint handle).
    ResourceId,
    ResourceIdAllocator
);
define_typed_id!(
    /// Unique identifier for a single tool/effect invocation binding.
    InvocationId,
    InvocationIdAllocator
);
define_typed_id!(
    /// Identity of a writer holding or requesting a session lease.
    WriterId,
    WriterIdAllocator
);
define_typed_id!(
    /// Unique identifier for a frozen prompt/memory contribution receipt.
    ContributionId,
    ContributionIdAllocator
);
define_typed_id!(
    /// Unique identifier for a steering or follow-up queue item.
    QueueItemId,
    QueueItemIdAllocator
);
define_typed_id!(
    /// Opaque handle referring to a broker-managed secret (never raw secret bytes).
    SecretHandleId,
    SecretHandleIdAllocator
);
define_typed_id!(
    /// Identifier for a candidate inside a finite retry universe (e.g., credential/endpoint candidate).
    CandidateId,
    CandidateIdAllocator
);
