use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::std_specs::cmp::PartialEqSpecImpl;

verus! {

/// Typed error surface for the Board & Beads Governance Kernel (RFC-0001 v5 §3.1, §4.2, §7 Phase 4).
#[derive(Debug, Clone, Copy)]
pub enum BoardKernelError {
    /// Checked non-wrapping `u64` monotonic watermark clock or lease expiration reached `u64::MAX`.
    ClockOverflow,
    /// `ROLLUP` provenance validation failed because `citations` was empty.
    EmptyRollupCitations,
    /// `ROLLUP` watermark exceeds current authoritative board clock (`rollup_watermark > current_clock`).
    FutureRollupWatermark,
    /// A cited `ROLLUP` source item does not exist (`!citation.exists`).
    MissingRollupCitation,
    /// A cited `ROLLUP` source item was stamped after `rollup_watermark` (`item_watermark > rollup_watermark`).
    CitationExceedsRollupWatermark,
    /// Operation rejected because the board is frozen under emergency `HALT` and caller is not a moderator.
    BoardHalted,
    /// Only an authorized moderator may lift emergency freeze (`UNHALT`).
    ModeratorRequired,
    /// Requested `DIBS` lease duration `ttl_watermarks` was zero.
    InvalidDibsTtl,
    /// Requested `DIBS` scope overlaps a live `DIBS` lease held by a distinct agent.
    DibsConflict {
        holder: AgentId,
    },
    /// Requested `DIBS` drop matched no live lease on the specified scope.
    DibsNotFound,
    /// Non-moderator attempted to drop a live `DIBS` lease held by a distinct agent.
    DibsPermissionDenied {
        holder: AgentId,
    },
    /// Attempted to claim a `BeadRecord` whose status is already `BeadStatus::Closed`.
    BeadClosed,
    /// Attempted to claim a `BeadRecord` already assigned to a distinct agent (`holder != claimer`).
    AlreadyClaimed {
        holder: AgentId,
    },
    /// `BeadPriority` exceeded valid urgency range `0..=4`.
    InvalidBeadPriority,
    /// Node index out of bounds (`>= num_nodes`) or `topo_rank.len() != num_nodes`.
    InvalidDagIndex,
    /// Proposed dependency edge violates strict DAG acyclicity or creates a dependency cycle.
    DependencyCycleDetected,
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for BoardKernelError {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for BoardKernelError {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (BoardKernelError::ClockOverflow, BoardKernelError::ClockOverflow) => true,
            (BoardKernelError::EmptyRollupCitations, BoardKernelError::EmptyRollupCitations) => true,
            (BoardKernelError::FutureRollupWatermark, BoardKernelError::FutureRollupWatermark) => true,
            (BoardKernelError::MissingRollupCitation, BoardKernelError::MissingRollupCitation) => true,
            (
                BoardKernelError::CitationExceedsRollupWatermark,
                BoardKernelError::CitationExceedsRollupWatermark,
            ) => true,
            (BoardKernelError::BoardHalted, BoardKernelError::BoardHalted) => true,
            (BoardKernelError::ModeratorRequired, BoardKernelError::ModeratorRequired) => true,
            (BoardKernelError::InvalidDibsTtl, BoardKernelError::InvalidDibsTtl) => true,
            (
                BoardKernelError::DibsConflict { holder: a },
                BoardKernelError::DibsConflict { holder: b },
            ) => *a == *b,
            (BoardKernelError::DibsNotFound, BoardKernelError::DibsNotFound) => true,
            (
                BoardKernelError::DibsPermissionDenied { holder: a },
                BoardKernelError::DibsPermissionDenied { holder: b },
            ) => *a == *b,
            (BoardKernelError::BeadClosed, BoardKernelError::BeadClosed) => true,
            (
                BoardKernelError::AlreadyClaimed { holder: a },
                BoardKernelError::AlreadyClaimed { holder: b },
            ) => *a == *b,
            (BoardKernelError::InvalidBeadPriority, BoardKernelError::InvalidBeadPriority) => true,
            (BoardKernelError::InvalidDagIndex, BoardKernelError::InvalidDagIndex) => true,
            (
                BoardKernelError::DependencyCycleDetected,
                BoardKernelError::DependencyCycleDetected,
            ) => true,
            _ => false,
        }
    }
}

impl Eq for BoardKernelError {}

} // verus!

macro_rules! define_board_u64_id {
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

define_board_u64_id!(
    /// Monotonic logical watermark stamped on every authoritative `BoardStore` mutation.
    Watermark
);

define_board_u64_id!(
    /// Authenticated Ed25519 / tripcode agent principal identifier.
    AgentId
);

define_board_u64_id!(
    /// Normalized governance scope hash identifier.
    ScopeHash
);

define_board_u64_id!(
    /// Normalized file path digest identifier within a board workspace.
    FileHash
);

define_board_u64_id!(
    /// Normalized symbol digest identifier within a file.
    SymbolHash
);

verus! {

impl Watermark {
    /// Checked non-wrapping increment (`+1`), returning `Err(BoardKernelError::ClockOverflow)` at `u64::MAX`.
    pub fn checked_next(self) -> (res: Result<Watermark, BoardKernelError>)
        ensures
            self.0 == u64::MAX ==>
                res == Err::<Watermark, BoardKernelError>(BoardKernelError::ClockOverflow),
            self.0 < u64::MAX ==>
                res == Ok::<Watermark, BoardKernelError>(Watermark((self.0 + 1) as u64)),
            match res {
                Ok(next) => next.0 == self.0 + 1 && next.0 > self.0,
                Err(e) => e == BoardKernelError::ClockOverflow && self.0 == u64::MAX,
            },
    {
        if self.0 == u64::MAX {
            Err(BoardKernelError::ClockOverflow)
        } else {
            Ok(Watermark(self.0 + 1))
        }
    }

    /// Checked non-wrapping addition (`self.0 + delta`), returning `Err(ClockOverflow)` on `u64` overflow.
    pub fn checked_add(self, delta: u64) -> (res: Result<Watermark, BoardKernelError>)
        ensures
            self.0 + delta > u64::MAX ==>
                res == Err::<Watermark, BoardKernelError>(BoardKernelError::ClockOverflow),
            self.0 + delta <= u64::MAX ==>
                res == Ok::<Watermark, BoardKernelError>(Watermark((self.0 + delta) as u64)),
    {
        if delta > u64::MAX - self.0 {
            Err(BoardKernelError::ClockOverflow)
        } else {
            Ok(Watermark(self.0 + delta))
        }
    }
}

/// Checked non-wrapping monotonic epistemic watermark clock (`BoardStore` clock monotonicity, RFC-0001 v5 §7 Phase 4).
#[derive(Debug, Clone, Copy)]
pub struct WatermarkClock {
    pub current: Watermark,
}

impl WatermarkClock {
    /// Construct a `WatermarkClock` initialized at `initial`.
    pub const fn new(initial: Watermark) -> (res: Self)
        ensures
            res == (WatermarkClock { current: initial }),
    {
        WatermarkClock { current: initial }
    }

    /// Read the current authoritative `Watermark`.
    pub const fn current(&self) -> (res: Watermark)
        ensures
            res == self.current,
    {
        self.current
    }

    /// Strictly advance the monotonic watermark clock by `+1`, failing closed at `u64::MAX`.
    pub fn advance(&mut self) -> (res: Result<Watermark, BoardKernelError>)
        ensures
            old(self).current.0 == u64::MAX ==> (
                res == Err::<Watermark, BoardKernelError>(BoardKernelError::ClockOverflow)
                && *final(self) == *old(self)
            ),
            old(self).current.0 < u64::MAX ==> (
                res == Ok::<Watermark, BoardKernelError>(
                    Watermark((old(self).current.0 + 1) as u64)
                )
                && final(self).current == res.unwrap()
            ),
            match res {
                Ok(next) => next.0 == old(self).current.0 + 1
                    && next.0 > old(self).current.0
                    && final(self).current == next,
                Err(e) => e == BoardKernelError::ClockOverflow
                    && old(self).current.0 == u64::MAX
                    && *final(self) == *old(self),
            },
    {
        match self.current.checked_next() {
            Ok(next) => {
                self.current = next;
                Ok(next)
            }
            Err(e) => Err(e),
        }
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for WatermarkClock {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for WatermarkClock {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        self.current == other.current
    }
}

impl Eq for WatermarkClock {}

/// Provenance citation entry referenced by an epistemic `ROLLUP` summary post.
#[derive(Debug, Clone, Copy)]
pub struct RollupCitation {
    pub item_id: u64,
    pub item_watermark: Watermark,
    pub exists: bool,
}

impl RollupCitation {
    pub const fn new(item_id: u64, item_watermark: Watermark, exists: bool) -> (res: Self)
        ensures
            res == (RollupCitation { item_id, item_watermark, exists }),
    {
        RollupCitation {
            item_id,
            item_watermark,
            exists,
        }
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for RollupCitation {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for RollupCitation {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        self.item_id == other.item_id
            && self.item_watermark == other.item_watermark
            && self.exists == other.exists
    }
}

impl Eq for RollupCitation {}

/// Pure specification of `ROLLUP` provenance & causal watermark validity:
/// `rollup_watermark <= current_clock`, non-empty `citations`, and every cited item exists
/// with `item_watermark <= rollup_watermark`.
pub open spec fn rollup_provenance_valid_spec(
    current_clock: Watermark,
    rollup_watermark: Watermark,
    citations: Seq<RollupCitation>,
) -> bool {
    &&& rollup_watermark.0 <= current_clock.0
    &&& citations.len() > 0
    &&& forall|i: int|
        0 <= i < citations.len() ==> (
            (#[trigger] citations[i]).exists
            && citations[i].item_watermark.0 <= rollup_watermark.0
        )
}

/// Verified `ROLLUP` provenance & watermark validator (RFC-0001 v5 §4.2, §7 Phase 4).
///
/// Proves (`ensures`) that `Ok(())` is returned **iff**:
/// 1. `rollup_watermark.0 <= current_clock.0`,
/// 2. `citations.len() > 0`, and
/// 3. `forall|i| 0 <= i < citations.len() ==> citations[i].exists && citations[i].item_watermark.0 <= rollup_watermark.0`.
pub fn validate_rollup_provenance(
    current_clock: Watermark,
    rollup_watermark: Watermark,
    citations: &[RollupCitation],
) -> (res: Result<(), BoardKernelError>)
    ensures
        res.is_ok() <==> (
            rollup_watermark.0 <= current_clock.0
            && citations@.len() > 0
            && forall|i: int|
                0 <= i < citations@.len() ==> (
                    (#[trigger] citations@[i]).exists
                    && citations@[i].item_watermark.0 <= rollup_watermark.0
                )
        ),
        res.is_ok() <==> rollup_provenance_valid_spec(current_clock, rollup_watermark, citations@),
        res.is_ok() ==> res == Ok::<(), BoardKernelError>(()),
        rollup_watermark.0 > current_clock.0 ==>
            res == Err::<(), BoardKernelError>(BoardKernelError::FutureRollupWatermark),
        (rollup_watermark.0 <= current_clock.0 && citations@.len() == 0) ==>
            res == Err::<(), BoardKernelError>(BoardKernelError::EmptyRollupCitations),
{
    if rollup_watermark.0 > current_clock.0 {
        return Err(BoardKernelError::FutureRollupWatermark);
    }
    if citations.len() == 0 {
        return Err(BoardKernelError::EmptyRollupCitations);
    }
    let mut idx: usize = 0;
    while idx < citations.len()
        invariant
            0 <= idx <= citations.len(),
            rollup_watermark.0 <= current_clock.0,
            citations@.len() > 0,
            forall|i: int|
                0 <= i < (idx as int) ==> (
                    (#[trigger] citations@[i]).exists
                    && citations@[i].item_watermark.0 <= rollup_watermark.0
                ),
        decreases citations.len() - idx,
    {
        let c = citations[idx];
        if !c.exists {
            assert(!citations@[idx as int].exists);
            return Err(BoardKernelError::MissingRollupCitation);
        }
        if c.item_watermark.0 > rollup_watermark.0 {
            assert(citations@[idx as int].item_watermark.0 > rollup_watermark.0);
            return Err(BoardKernelError::CitationExceedsRollupWatermark);
        }
        idx = idx + 1;
    }
    Ok(())
}

} // verus!
