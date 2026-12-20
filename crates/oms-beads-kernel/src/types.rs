use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::std_specs::cmp::PartialEqSpecImpl;

verus! {

/// Maximum valid `BeadPriority` value (`0..=4`, where `0` = P0 critical/highest urgency
/// and `4` = P4 backlog/lowest urgency).
pub const MAX_BEAD_PRIORITY: u8 = 4;

/// Typed error surface for the Verus-verified Beads kernel
/// (RFC-0001 v5 §3.1, §4.2, §7 Phase 4).
#[derive(Debug, Clone, Copy)]
pub enum BeadsKernelError {
    /// Checked non-wrapping `u64` counter (`BeadId` or `BeadRev`) reached `u64::MAX`.
    CounterOverflow,
    /// `BeadPriority` exceeded valid urgency range `0..=4`.
    InvalidPriority,
    /// Optimistic CAS revision check failed (`bead.rev != expected_rev`).
    RevisionMismatch,
    /// Attempted to claim or release a bead whose status is `BeadStatus::Closed`.
    BeadClosed,
    /// Attempted to reopen a bead whose status is not `BeadStatus::Closed`.
    BeadNotClosed,
    /// Attempted to claim a bead already assigned to a distinct agent (`holder != claimer`).
    AlreadyClaimed {
        holder: AgentId,
    },
    /// Attempted to release a bead claim by a caller who is not the current assignee.
    NotClaimHolder,
    /// Bead index or parent index is out of bounds or references the bead itself.
    InvalidBeadIndex,
    /// Proposed bead `id` does not strictly increase above existing bead IDs.
    NonMonotonicBeadId,
    /// Proposed dependency edge already exists in the graph.
    DuplicateEdge,
    /// Proposed dependency edge is a self-loop or closes a cycle in the dependency DAG.
    DependencyCycleDetected,
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for BeadsKernelError {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for BeadsKernelError {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (BeadsKernelError::CounterOverflow, BeadsKernelError::CounterOverflow) => true,
            (BeadsKernelError::InvalidPriority, BeadsKernelError::InvalidPriority) => true,
            (BeadsKernelError::RevisionMismatch, BeadsKernelError::RevisionMismatch) => true,
            (BeadsKernelError::BeadClosed, BeadsKernelError::BeadClosed) => true,
            (BeadsKernelError::BeadNotClosed, BeadsKernelError::BeadNotClosed) => true,
            (
                BeadsKernelError::AlreadyClaimed { holder: a },
                BeadsKernelError::AlreadyClaimed { holder: b },
            ) => *a == *b,
            (BeadsKernelError::NotClaimHolder, BeadsKernelError::NotClaimHolder) => true,
            (BeadsKernelError::InvalidBeadIndex, BeadsKernelError::InvalidBeadIndex) => true,
            (BeadsKernelError::NonMonotonicBeadId, BeadsKernelError::NonMonotonicBeadId) => true,
            (BeadsKernelError::DuplicateEdge, BeadsKernelError::DuplicateEdge) => true,
            (
                BeadsKernelError::DependencyCycleDetected,
                BeadsKernelError::DependencyCycleDetected,
            ) => true,
            _ => false,
        }
    }
}

impl Eq for BeadsKernelError {}

} // verus!

macro_rules! define_beads_u64_id {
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

define_beads_u64_id!(
    /// Strictly increasing unique Beads issue identifier.
    BeadId
);

define_beads_u64_id!(
    /// Monotonic optimistic CAS revision counter for a Beads issue.
    BeadRev
);

define_beads_u64_id!(
    /// Authenticated agent principal identifier.
    AgentId
);

verus! {

impl BeadId {
    /// Checked non-wrapping increment (`+1`), failing closed at `u64::MAX`
    /// with `Err(BeadsKernelError::CounterOverflow)`.
    pub fn checked_next(self) -> (res: Result<BeadId, BeadsKernelError>)
        ensures
            self.0 == u64::MAX ==>
                res == Err::<BeadId, BeadsKernelError>(BeadsKernelError::CounterOverflow),
            self.0 < u64::MAX ==>
                res == Ok::<BeadId, BeadsKernelError>(BeadId((self.0 + 1) as u64)),
            match res {
                Ok(next) => next.0 == self.0 + 1 && next.0 > self.0,
                Err(e) => e == BeadsKernelError::CounterOverflow && self.0 == u64::MAX,
            },
    {
        if self.0 == u64::MAX {
            Err(BeadsKernelError::CounterOverflow)
        } else {
            Ok(BeadId(self.0 + 1))
        }
    }
}

impl BeadRev {
    /// Checked non-wrapping increment (`+1`), failing closed at `u64::MAX`
    /// with `Err(BeadsKernelError::CounterOverflow)`.
    pub fn checked_next(self) -> (res: Result<BeadRev, BeadsKernelError>)
        ensures
            self.0 == u64::MAX ==>
                res == Err::<BeadRev, BeadsKernelError>(BeadsKernelError::CounterOverflow),
            self.0 < u64::MAX ==>
                res == Ok::<BeadRev, BeadsKernelError>(BeadRev((self.0 + 1) as u64)),
            match res {
                Ok(next) => next.0 == self.0 + 1 && next.0 > self.0,
                Err(e) => e == BeadsKernelError::CounterOverflow && self.0 == u64::MAX,
            },
    {
        if self.0 == u64::MAX {
            Err(BeadsKernelError::CounterOverflow)
        } else {
            Ok(BeadRev(self.0 + 1))
        }
    }
}

/// Exact spec-correspondent equality helper on `Option<AgentId>`.
pub fn opt_agent_eq(a: Option<AgentId>, b: Option<AgentId>) -> (res: bool)
    ensures
        res == (a == b),
{
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

/// Exact spec-correspondent equality helper on `Option<usize>`.
pub fn opt_usize_eq(a: Option<usize>, b: Option<usize>) -> (res: bool)
    ensures
        res == (a == b),
{
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

/// Bounded issue priority (`0..=4`, where `0` = critical highest urgency and `4` = backlog).
#[derive(Debug, Clone, Copy)]
pub struct BeadPriority(pub u8);

impl BeadPriority {
    /// Pure spec validity predicate: priority lies within `0..=4`.
    pub open spec fn valid_spec(self) -> bool {
        self.0 <= MAX_BEAD_PRIORITY
    }

    /// Checked constructor enforcing `raw <= MAX_BEAD_PRIORITY` (`4`).
    pub fn new_checked(raw: u8) -> (res: Result<Self, BeadsKernelError>)
        ensures
            (raw <= MAX_BEAD_PRIORITY) <==> res.is_ok(),
            raw <= MAX_BEAD_PRIORITY ==>
                res == Ok::<Self, BeadsKernelError>(BeadPriority(raw)),
            raw > MAX_BEAD_PRIORITY ==>
                res == Err::<Self, BeadsKernelError>(BeadsKernelError::InvalidPriority),
            res.is_ok() ==> res.unwrap().valid_spec(),
    {
        if raw <= MAX_BEAD_PRIORITY {
            Ok(BeadPriority(raw))
        } else {
            Err(BeadsKernelError::InvalidPriority)
        }
    }

    /// Runtime validity check (`0..=4`).
    pub const fn is_valid(self) -> (res: bool)
        ensures
            res == self.valid_spec(),
    {
        self.0 <= MAX_BEAD_PRIORITY
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for BeadPriority {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for BeadPriority {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        self.0 == other.0
    }
}

impl Eq for BeadPriority {}

/// Lifecycle status of a Beads issue.
#[derive(Debug, Clone, Copy)]
pub enum BeadStatus {
    /// Open work item participating in the `Ready ⊔ Blocked` frontier partition.
    Open,
    /// Work item atomically claimed and actively in progress by an assigned agent.
    InProgress,
    /// Completed work item; unblocks dependent child beads and counts toward epic rollup.
    Closed,
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for BeadStatus {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for BeadStatus {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (BeadStatus::Open, BeadStatus::Open) => true,
            (BeadStatus::InProgress, BeadStatus::InProgress) => true,
            (BeadStatus::Closed, BeadStatus::Closed) => true,
            _ => false,
        }
    }
}

impl Eq for BeadStatus {}

/// Issue classification faithful to upstream `beads.ts` and `oms-tool-board/src/beads.rs`.
#[derive(Debug, Clone, Copy)]
pub enum BeadIssueType {
    Bug,
    Feature,
    Task,
    Epic,
    Chore,
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for BeadIssueType {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for BeadIssueType {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (BeadIssueType::Bug, BeadIssueType::Bug) => true,
            (BeadIssueType::Feature, BeadIssueType::Feature) => true,
            (BeadIssueType::Task, BeadIssueType::Task) => true,
            (BeadIssueType::Epic, BeadIssueType::Epic) => true,
            (BeadIssueType::Chore, BeadIssueType::Chore) => true,
            _ => false,
        }
    }
}

impl Eq for BeadIssueType {}

/// Dependency edge classification faithful to upstream Beads.
#[derive(Debug, Clone, Copy)]
pub enum DepKind {
    /// Execution-blocking dependency enforcing strict DAG acyclicity.
    Blocks,
    /// Parent-child hierarchy link (e.g., child task rolled up into a parent epic).
    ParentChild,
    /// Informational non-blocking link.
    Related,
}

impl DepKind {
    /// Returns `true` iff this dependency kind enforces execution blocking and DAG acyclicity.
    pub const fn is_blocking(self) -> (res: bool)
        ensures
            res == (self == DepKind::Blocks),
    {
        match self {
            DepKind::Blocks => true,
            DepKind::ParentChild | DepKind::Related => false,
        }
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for DepKind {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for DepKind {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (DepKind::Blocks, DepKind::Blocks) => true,
            (DepKind::ParentChild, DepKind::ParentChild) => true,
            (DepKind::Related, DepKind::Related) => true,
            _ => false,
        }
    }
}

impl Eq for DepKind {}

/// Core Beads issue node tracked in the verified dependency graph and CAS lifecycle kernel.
#[derive(Debug, Clone, Copy)]
pub struct BeadNode {
    pub id: BeadId,
    pub rev: BeadRev,
    pub issue_type: BeadIssueType,
    pub status: BeadStatus,
    pub priority: BeadPriority,
    pub assignee: Option<AgentId>,
    pub parent_idx: Option<usize>,
}

impl BeadNode {
    /// Structural invariant of a `BeadNode` (`priority` lies within `0..=4`).
    pub open spec fn inv(&self) -> bool {
        self.priority.valid_spec()
    }

    /// Direct constructor.
    pub const fn new(
        id: BeadId,
        rev: BeadRev,
        issue_type: BeadIssueType,
        status: BeadStatus,
        priority: BeadPriority,
        assignee: Option<AgentId>,
        parent_idx: Option<usize>,
    ) -> (res: Self)
        ensures
            res == (BeadNode {
                id,
                rev,
                issue_type,
                status,
                priority,
                assignee,
                parent_idx,
            }),
    {
        BeadNode {
            id,
            rev,
            issue_type,
            status,
            priority,
            assignee,
            parent_idx,
        }
    }

    /// Checked constructor for a fresh unassigned `Open` bead at revision `0`.
    pub fn new_open(
        id: BeadId,
        issue_type: BeadIssueType,
        priority: BeadPriority,
        parent_idx: Option<usize>,
    ) -> (res: Result<Self, BeadsKernelError>)
        ensures
            priority.valid_spec() <==> res.is_ok(),
            !priority.valid_spec() ==>
                res == Err::<Self, BeadsKernelError>(BeadsKernelError::InvalidPriority),
            res.is_ok() ==> (
                res.unwrap().inv()
                && res.unwrap() == (BeadNode {
                    id,
                    rev: BeadRev(0),
                    issue_type,
                    status: BeadStatus::Open,
                    priority,
                    assignee: None,
                    parent_idx,
                })
            ),
    {
        if !priority.is_valid() {
            return Err(BeadsKernelError::InvalidPriority);
        }
        Ok(BeadNode {
            id,
            rev: BeadRev(0),
            issue_type,
            status: BeadStatus::Open,
            priority,
            assignee: None,
            parent_idx,
        })
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for BeadNode {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for BeadNode {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        self.id == other.id
            && self.rev == other.rev
            && self.issue_type == other.issue_type
            && self.status == other.status
            && self.priority == other.priority
            && opt_agent_eq(self.assignee, other.assignee)
            && opt_usize_eq(self.parent_idx, other.parent_idx)
    }
}

impl Eq for BeadNode {}

/// Directed blocking dependency edge in the Beads DAG:
/// `child_idx` depends on (is blocked by) `blocker_idx` until `beads[blocker_idx].status == Closed`.
#[derive(Debug, Clone, Copy)]
pub struct DepEdge {
    pub child_idx: usize,
    pub blocker_idx: usize,
}

impl DepEdge {
    pub const fn new(child_idx: usize, blocker_idx: usize) -> (res: Self)
        ensures
            res == (DepEdge { child_idx, blocker_idx }),
    {
        DepEdge {
            child_idx,
            blocker_idx,
        }
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for DepEdge {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for DepEdge {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        self.child_idx == other.child_idx && self.blocker_idx == other.blocker_idx
    }
}

impl Eq for DepEdge {}

} // verus!
