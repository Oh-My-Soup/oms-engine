use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::std_specs::cmp::PartialEqSpecImpl;

use crate::clock::{AgentId, BoardKernelError, FileHash, SymbolHash, Watermark};

verus! {

/// Hierarchical board governance turf scope matching `oms-tool-board` (`board:<id>`, `path:<f>`, `sym:<f>::<s>`).
#[derive(Debug, Clone, Copy)]
pub enum TurfScope {
    /// Board-wide turf covering every file and symbol on `board_id`.
    WholeBoard {
        board_id: u64,
    },
    /// File-level turf covering `file_hash` and every symbol inside `file_hash` on `board_id`.
    FilePath {
        board_id: u64,
        file_hash: FileHash,
    },
    /// Symbol-level turf covering a specific `(file_hash, sym_hash)` on `board_id`.
    FileSymbol {
        board_id: u64,
        file_hash: FileHash,
        sym_hash: SymbolHash,
    },
}

impl TurfScope {
    /// Pure spec accessor for the owning `board_id`.
    pub open spec fn board_id_spec(self) -> u64 {
        match self {
            TurfScope::WholeBoard { board_id } => board_id,
            TurfScope::FilePath { board_id, .. } => board_id,
            TurfScope::FileSymbol { board_id, .. } => board_id,
        }
    }

    /// Runtime accessor for the owning `board_id`.
    pub const fn board_id(self) -> (res: u64)
        ensures
            res == self.board_id_spec(),
    {
        match self {
            TurfScope::WholeBoard { board_id } => board_id,
            TurfScope::FilePath { board_id, .. } => board_id,
            TurfScope::FileSymbol { board_id, .. } => board_id,
        }
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for TurfScope {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for TurfScope {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (
                TurfScope::WholeBoard { board_id: ba },
                TurfScope::WholeBoard { board_id: bb },
            ) => *ba == *bb,
            (
                TurfScope::FilePath { board_id: ba, file_hash: fa },
                TurfScope::FilePath { board_id: bb, file_hash: fb },
            ) => *ba == *bb && *fa == *fb,
            (
                TurfScope::FileSymbol { board_id: ba, file_hash: fa, sym_hash: sa },
                TurfScope::FileSymbol { board_id: bb, file_hash: fb, sym_hash: sb },
            ) => *ba == *bb && *fa == *fb && *sa == *sb,
            _ => false,
        }
    }
}

impl Eq for TurfScope {}

/// Pure specification of hierarchical turf overlap:
/// - Scopes on distinct boards never overlap.
/// - `WholeBoard(b)` overlaps every `WholeBoard(b)`, `FilePath(b, f)`, and `FileSymbol(b, f, s)`.
/// - `FilePath(b, f)` overlaps `WholeBoard(b)`, `FilePath(b, f)`, and every `FileSymbol(b, f, s)`.
/// - `FileSymbol(b, f, s)` overlaps `WholeBoard(b)`, `FilePath(b, f)`, and `FileSymbol(b, f, s)`.
pub open spec fn scopes_overlap_spec(a: TurfScope, b: TurfScope) -> bool {
    match (a, b) {
        (TurfScope::WholeBoard { board_id: ba }, TurfScope::WholeBoard { board_id: bb }) => {
            ba == bb
        }
        (TurfScope::WholeBoard { board_id: ba }, TurfScope::FilePath { board_id: bb, .. }) => {
            ba == bb
        }
        (TurfScope::WholeBoard { board_id: ba }, TurfScope::FileSymbol { board_id: bb, .. }) => {
            ba == bb
        }
        (TurfScope::FilePath { board_id: ba, .. }, TurfScope::WholeBoard { board_id: bb }) => {
            ba == bb
        }
        (
            TurfScope::FilePath { board_id: ba, file_hash: fa },
            TurfScope::FilePath { board_id: bb, file_hash: fb },
        ) => ba == bb && fa == fb,
        (
            TurfScope::FilePath { board_id: ba, file_hash: fa },
            TurfScope::FileSymbol { board_id: bb, file_hash: fb, .. },
        ) => ba == bb && fa == fb,
        (TurfScope::FileSymbol { board_id: ba, .. }, TurfScope::WholeBoard { board_id: bb }) => {
            ba == bb
        }
        (
            TurfScope::FileSymbol { board_id: ba, file_hash: fa, .. },
            TurfScope::FilePath { board_id: bb, file_hash: fb },
        ) => ba == bb && fa == fb,
        (
            TurfScope::FileSymbol { board_id: ba, file_hash: fa, sym_hash: sa },
            TurfScope::FileSymbol { board_id: bb, file_hash: fb, sym_hash: sb },
        ) => ba == bb && fa == fb && sa == sb,
    }
}

/// Proof lemma: `scopes_overlap_spec` is symmetric (`scopes_overlap(a, b) == scopes_overlap(b, a)`).
pub proof fn lemma_scopes_overlap_symmetric(a: TurfScope, b: TurfScope)
    ensures
        scopes_overlap_spec(a, b) == scopes_overlap_spec(b, a),
{
}

/// Proof lemma: `scopes_overlap_spec` is reflexive (`scopes_overlap(a, a) == true`).
pub proof fn lemma_scopes_overlap_reflexive(a: TurfScope)
    ensures
        scopes_overlap_spec(a, a),
{
}

/// Proof lemma: `WholeBoard { board_id }` overlaps every scope on `board_id` and no scope on any other board.
pub proof fn lemma_whole_board_overlaps_all_on_board(board_id: u64, s: TurfScope)
    ensures
        scopes_overlap_spec(TurfScope::WholeBoard { board_id }, s) <==> (s.board_id_spec() == board_id),
        scopes_overlap_spec(s, TurfScope::WholeBoard { board_id }) <==> (s.board_id_spec() == board_id),
{
}

/// Proof lemma: `FilePath(board_id, f)` overlaps `FilePath(board_id, f)` and every `FileSymbol(board_id, f, s)` in `f`.
pub proof fn lemma_file_path_overlaps_file_and_symbols(
    board_id: u64,
    f: FileHash,
    s: SymbolHash,
)
    ensures
        scopes_overlap_spec(
            TurfScope::FilePath { board_id, file_hash: f },
            TurfScope::FilePath { board_id, file_hash: f },
        ),
        scopes_overlap_spec(
            TurfScope::FilePath { board_id, file_hash: f },
            TurfScope::FileSymbol { board_id, file_hash: f, sym_hash: s },
        ),
        scopes_overlap_spec(
            TurfScope::FileSymbol { board_id, file_hash: f, sym_hash: s },
            TurfScope::FilePath { board_id, file_hash: f },
        ),
{
}

/// Verified symmetric hierarchical turf overlap check.
///
/// Proves:
/// - Exact equivalence with `scopes_overlap_spec(a, b)` and symmetric `scopes_overlap_spec(b, a)`.
/// - `WholeBoard` overlaps every file and symbol on that board.
/// - `FilePath(f)` overlaps `FilePath(f)` and every `FileSymbol(f, s)` in that file.
pub fn scopes_overlap(a: TurfScope, b: TurfScope) -> (res: bool)
    ensures
        res == scopes_overlap_spec(a, b),
        res == scopes_overlap_spec(b, a),
{
    match (a, b) {
        (TurfScope::WholeBoard { board_id: ba }, TurfScope::WholeBoard { board_id: bb }) => {
            ba == bb
        }
        (TurfScope::WholeBoard { board_id: ba }, TurfScope::FilePath { board_id: bb, .. }) => {
            ba == bb
        }
        (TurfScope::WholeBoard { board_id: ba }, TurfScope::FileSymbol { board_id: bb, .. }) => {
            ba == bb
        }
        (TurfScope::FilePath { board_id: ba, .. }, TurfScope::WholeBoard { board_id: bb }) => {
            ba == bb
        }
        (
            TurfScope::FilePath { board_id: ba, file_hash: fa },
            TurfScope::FilePath { board_id: bb, file_hash: fb },
        ) => ba == bb && fa == fb,
        (
            TurfScope::FilePath { board_id: ba, file_hash: fa },
            TurfScope::FileSymbol { board_id: bb, file_hash: fb, .. },
        ) => ba == bb && fa == fb,
        (TurfScope::FileSymbol { board_id: ba, .. }, TurfScope::WholeBoard { board_id: bb }) => {
            ba == bb
        }
        (
            TurfScope::FileSymbol { board_id: ba, file_hash: fa, .. },
            TurfScope::FilePath { board_id: bb, file_hash: fb },
        ) => ba == bb && fa == fb,
        (
            TurfScope::FileSymbol { board_id: ba, file_hash: fa, sym_hash: sa },
            TurfScope::FileSymbol { board_id: bb, file_hash: fb, sym_hash: sb },
        ) => ba == bb && fa == fb && sa == sb,
    }
}

/// Exclusive `DIBS` turf lease record bounded by an expiration watermark (`expires_at_watermark`).
#[derive(Debug, Clone, Copy)]
pub struct DibsLease {
    pub holder: AgentId,
    pub scope: TurfScope,
    pub expires_at_watermark: Watermark,
}

impl DibsLease {
    pub const fn new(
        holder: AgentId,
        scope: TurfScope,
        expires_at_watermark: Watermark,
    ) -> (res: Self)
        ensures
            res == (DibsLease { holder, scope, expires_at_watermark }),
    {
        DibsLease {
            holder,
            scope,
            expires_at_watermark,
        }
    }

    /// Pure spec predicate: lease is live at logical watermark `now` iff `now < expires_at_watermark`.
    pub open spec fn is_live_at_spec(self, now: Watermark) -> bool {
        now.0 < self.expires_at_watermark.0
    }

    /// Checked runtime predicate: returns `true` iff `now.0 < self.expires_at_watermark.0`.
    pub fn is_live_at(&self, now: Watermark) -> (res: bool)
        ensures
            res == self.is_live_at_spec(now),
            res == (now.0 < self.expires_at_watermark.0),
    {
        now.0 < self.expires_at_watermark.0
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for DibsLease {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for DibsLease {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        self.holder == other.holder
            && self.scope == other.scope
            && self.expires_at_watermark == other.expires_at_watermark
    }
}

impl Eq for DibsLease {}

/// Outcome of `BoardGovernanceState::evaluate_may_write` (`may_write` gate).
#[derive(Debug, Clone, Copy)]
pub enum WriteGateDecision {
    /// Mutation on `target` is permitted for `writer`.
    Allowed,
    /// Mutation is blocked by active board-wide emergency `HALT`.
    BlockedByHalt,
    /// Mutation is blocked by a live overlapping `DIBS` turf lease owned by `holder != writer`.
    BlockedByDibs {
        holder: AgentId,
    },
}

impl WriteGateDecision {
    pub open spec fn is_allowed_spec(self) -> bool {
        self == WriteGateDecision::Allowed
    }

    pub fn is_allowed(&self) -> (res: bool)
        ensures
            res == self.is_allowed_spec(),
    {
        match self {
            WriteGateDecision::Allowed => true,
            WriteGateDecision::BlockedByHalt | WriteGateDecision::BlockedByDibs { .. } => false,
        }
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for WriteGateDecision {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for WriteGateDecision {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (WriteGateDecision::Allowed, WriteGateDecision::Allowed) => true,
            (WriteGateDecision::BlockedByHalt, WriteGateDecision::BlockedByHalt) => true,
            (
                WriteGateDecision::BlockedByDibs { holder: a },
                WriteGateDecision::BlockedByDibs { holder: b },
            ) => *a == *b,
            _ => false,
        }
    }
}

impl Eq for WriteGateDecision {}

/// Pure specification of `DIBS` turf mutual exclusion across `leases` at logical watermark `now`:
/// no two live leases held by distinct agents ever overlap.
pub open spec fn no_conflicting_live_dibs_at_spec(
    leases: Seq<DibsLease>,
    now: Watermark,
) -> bool {
    forall|i: int, j: int|
        0 <= i < leases.len()
            && 0 <= j < leases.len()
            && (#[trigger] leases[i]).is_live_at_spec(now)
            && (#[trigger] leases[j]).is_live_at_spec(now)
            && leases[i].holder != leases[j].holder
            ==> !scopes_overlap_spec(leases[i].scope, leases[j].scope)
}

/// Pure specification: whether a distinct agent `holder != writer` holds a live overlapping `DibsLease`
/// on `target` at `now`.
pub open spec fn has_foreign_live_overlapping_dibs_spec(
    leases: Seq<DibsLease>,
    now: Watermark,
    writer: AgentId,
    target: TurfScope,
) -> bool {
    exists|k: int|
        0 <= k < leases.len()
            && (#[trigger] leases[k]).is_live_at_spec(now)
            && leases[k].holder != writer
            && scopes_overlap_spec(leases[k].scope, target)
}

/// Proof helper: monotonic watermark progression preserves `no_conflicting_live_dibs_at_spec`
/// because liveness (`now < expires_at_watermark`) only expires and never resurrects as `now` grows.
pub proof fn lemma_clock_advance_preserves_dibs_exclusivity(
    leases: Seq<DibsLease>,
    prev: Watermark,
    next: Watermark,
)
    requires
        no_conflicting_live_dibs_at_spec(leases, prev),
        next.0 >= prev.0,
    ensures
        no_conflicting_live_dibs_at_spec(leases, next),
{
    assert forall|i: int, j: int|
        0 <= i < leases.len()
            && 0 <= j < leases.len()
            && (#[trigger] leases[i]).is_live_at_spec(next)
            && (#[trigger] leases[j]).is_live_at_spec(next)
            && leases[i].holder != leases[j].holder
        implies !scopes_overlap_spec(leases[i].scope, leases[j].scope) by {
        assert(leases[i].is_live_at_spec(prev));
        assert(leases[j].is_live_at_spec(prev));
    };
}

/// Verified Board Governance state machine managing monotonic `clock`, emergency `HALT`,
/// and exclusive hierarchical `DIBS` turf leases.
#[derive(Debug, Clone)]
pub struct BoardGovernanceState {
    pub clock: Watermark,
    pub halted: bool,
    pub active_dibs: Vec<DibsLease>,
}

impl BoardGovernanceState {
    /// Inductive governance invariant: no two distinct agents simultaneously hold live overlapping
    /// `DibsLease`s at `self.clock`.
    pub open spec fn inv(&self) -> bool {
        no_conflicting_live_dibs_at_spec(self.active_dibs@, self.clock)
    }

    /// Construct a clean `BoardGovernanceState` at `initial_clock` (`halted = false`, empty `active_dibs`).
    pub fn new(initial_clock: Watermark) -> (res: Self)
        ensures
            res.inv(),
            res.clock == initial_clock,
            !res.halted,
            res.active_dibs@.len() == 0,
    {
        BoardGovernanceState {
            clock: initial_clock,
            halted: false,
            active_dibs: Vec::new(),
        }
    }

    /// Executable runtime mirror of `self.inv()`.
    pub fn check_inv(&self) -> (res: bool)
        ensures
            res == self.inv(),
    {
        let mut i: usize = 0;
        while i < self.active_dibs.len()
            invariant
                0 <= i <= self.active_dibs.len(),
                forall|a: int, b: int|
                    0 <= a < (i as int)
                        && 0 <= b < self.active_dibs@.len()
                        && (#[trigger] self.active_dibs@[a]).is_live_at_spec(self.clock)
                        && (#[trigger] self.active_dibs@[b]).is_live_at_spec(self.clock)
                        && self.active_dibs@[a].holder != self.active_dibs@[b].holder
                        ==> !scopes_overlap_spec(
                            self.active_dibs@[a].scope,
                            self.active_dibs@[b].scope,
                        ),
            decreases self.active_dibs.len() - i,
        {
            let li = self.active_dibs[i];
            if li.is_live_at(self.clock) {
                let mut j: usize = 0;
                while j < self.active_dibs.len()
                    invariant
                        0 <= i < self.active_dibs.len(),
                        0 <= j <= self.active_dibs.len(),
                        li == self.active_dibs@[i as int],
                        li.is_live_at_spec(self.clock),
                        forall|a: int, b: int|
                            0 <= a < (i as int)
                                && 0 <= b < self.active_dibs@.len()
                                && (#[trigger] self.active_dibs@[a]).is_live_at_spec(self.clock)
                                && (#[trigger] self.active_dibs@[b]).is_live_at_spec(self.clock)
                                && self.active_dibs@[a].holder != self.active_dibs@[b].holder
                                ==> !scopes_overlap_spec(
                                    self.active_dibs@[a].scope,
                                    self.active_dibs@[b].scope,
                                ),
                        forall|b: int|
                            0 <= b < (j as int)
                                && (#[trigger] self.active_dibs@[b]).is_live_at_spec(self.clock)
                                && li.holder != self.active_dibs@[b].holder
                                ==> !scopes_overlap_spec(li.scope, self.active_dibs@[b].scope),
                    decreases self.active_dibs.len() - j,
                {
                    let lj = self.active_dibs[j];
                    if lj.is_live_at(self.clock)
                        && li.holder != lj.holder
                        && scopes_overlap(li.scope, lj.scope)
                    {
                        assert(self.active_dibs@[i as int].is_live_at_spec(self.clock));
                        assert(self.active_dibs@[j as int].is_live_at_spec(self.clock));
                        assert(self.active_dibs@[i as int].holder != self.active_dibs@[j as int].holder);
                        assert(scopes_overlap_spec(
                            self.active_dibs@[i as int].scope,
                            self.active_dibs@[j as int].scope,
                        ));
                        return false;
                    }
                    j = j + 1;
                }
            }
            i = i + 1;
        }
        true
    }

    /// Evaluate whether `writer` is permitted to write to `target` at `self.clock`.
    ///
    /// Machine-checked guarantees:
    /// - **Theorem 1 (`HALT` Soundness)**: `self.halted && !is_moderator ==> res == BlockedByHalt` (never `Allowed`).
    /// - **Theorem 2 (`DIBS` Turf Mutual Exclusion)**: if any distinct agent holds a live `DibsLease`
    ///   overlapping `target` at `self.clock`, `res` is NEVER `Allowed`.
    pub fn evaluate_may_write(
        &self,
        writer: AgentId,
        is_moderator: bool,
        target: TurfScope,
    ) -> (res: WriteGateDecision)
        ensures
            (res == WriteGateDecision::BlockedByHalt) <==> (self.halted && !is_moderator),
            (self.halted && !is_moderator) ==> res != WriteGateDecision::Allowed,
            has_foreign_live_overlapping_dibs_spec(
                self.active_dibs@,
                self.clock,
                writer,
                target,
            ) ==> res != WriteGateDecision::Allowed,
            (res == WriteGateDecision::Allowed) <==> (
                (!self.halted || is_moderator)
                && !has_foreign_live_overlapping_dibs_spec(
                    self.active_dibs@,
                    self.clock,
                    writer,
                    target,
                )
            ),
            match res {
                WriteGateDecision::BlockedByDibs { holder } => {
                    (!self.halted || is_moderator)
                        && holder != writer
                        && exists|k: int|
                            0 <= k < self.active_dibs@.len()
                                && (#[trigger] self.active_dibs@[k]).is_live_at_spec(self.clock)
                                && self.active_dibs@[k].holder == holder
                                && scopes_overlap_spec(self.active_dibs@[k].scope, target)
                }
                _ => true,
            },
    {
        if self.halted && !is_moderator {
            return WriteGateDecision::BlockedByHalt;
        }
        let mut idx: usize = 0;
        while idx < self.active_dibs.len()
            invariant
                !self.halted || is_moderator,
                0 <= idx <= self.active_dibs.len(),
                forall|k: int|
                    0 <= k < (idx as int) ==> !(
                        (#[trigger] self.active_dibs@[k]).is_live_at_spec(self.clock)
                        && self.active_dibs@[k].holder != writer
                        && scopes_overlap_spec(self.active_dibs@[k].scope, target)
                    ),
            decreases self.active_dibs.len() - idx,
        {
            let lease = self.active_dibs[idx];
            if lease.is_live_at(self.clock)
                && lease.holder != writer
                && scopes_overlap(lease.scope, target)
            {
                assert(self.active_dibs@[idx as int].is_live_at_spec(self.clock));
                assert(self.active_dibs@[idx as int].holder == lease.holder);
                assert(scopes_overlap_spec(self.active_dibs@[idx as int].scope, target));
                return WriteGateDecision::BlockedByDibs {
                    holder: lease.holder,
                };
            }
            idx = idx + 1;
        }
        WriteGateDecision::Allowed
    }

    /// Acquire an exclusive `DIBS` turf lease on `scope` for `ttl_watermarks` (> 0) beyond the newly
    /// advanced board watermark.
    ///
    /// Rejects fail-closed (leaving `*self` unchanged) if:
    /// - `self.halted && !is_moderator` (`Err(BoardHalted)`),
    /// - `ttl_watermarks == 0` (`Err(InvalidDibsTtl)`),
    /// - any live overlapping `DibsLease` at `old(self).clock` is held by `holder != requester` (`Err(DibsConflict { holder })`), or
    /// - advancing the clock or computing `next_clock + ttl_watermarks` overflows `u64::MAX` (`Err(ClockOverflow)`).
    pub fn acquire_dibs(
        &mut self,
        requester: AgentId,
        is_moderator: bool,
        scope: TurfScope,
        ttl_watermarks: u64,
    ) -> (res: Result<Watermark, BoardKernelError>)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            res.is_err() ==> (
                *final(self) == *old(self)
                && final(self).clock == old(self).clock
                && final(self).halted == old(self).halted
                && final(self).active_dibs@ == old(self).active_dibs@
            ),
            (old(self).halted && !is_moderator) ==>
                res == Err::<Watermark, BoardKernelError>(BoardKernelError::BoardHalted),
            ((!old(self).halted || is_moderator) && ttl_watermarks == 0) ==>
                res == Err::<Watermark, BoardKernelError>(BoardKernelError::InvalidDibsTtl),
            ((!old(self).halted || is_moderator)
                && ttl_watermarks > 0
                && has_foreign_live_overlapping_dibs_spec(
                    old(self).active_dibs@,
                    old(self).clock,
                    requester,
                    scope,
                )) ==> res.is_err(),
            res.is_ok() <==> (
                (!old(self).halted || is_moderator)
                && ttl_watermarks > 0
                && !has_foreign_live_overlapping_dibs_spec(
                    old(self).active_dibs@,
                    old(self).clock,
                    requester,
                    scope,
                )
                && old(self).clock.0 < u64::MAX
                && (old(self).clock.0 + 1 + ttl_watermarks <= u64::MAX)
            ),
            res.is_ok() ==> (
                res.unwrap().0 == old(self).clock.0 + 1
                && res.unwrap().0 > old(self).clock.0
                && final(self).clock == res.unwrap()
                && final(self).halted == old(self).halted
                && final(self).active_dibs@ == old(self).active_dibs@.push(DibsLease {
                    holder: requester,
                    scope,
                    expires_at_watermark: Watermark((res.unwrap().0 + ttl_watermarks) as u64),
                })
                && final(self).active_dibs@[final(self).active_dibs@.len() - 1].is_live_at_spec(
                    final(self).clock,
                )
            ),
    {
        if self.halted && !is_moderator {
            return Err(BoardKernelError::BoardHalted);
        }
        if ttl_watermarks == 0 {
            return Err(BoardKernelError::InvalidDibsTtl);
        }
        let mut idx: usize = 0;
        while idx < self.active_dibs.len()
            invariant
                *self == *old(self),
                self.inv(),
                !self.halted || is_moderator,
                ttl_watermarks > 0,
                0 <= idx <= self.active_dibs.len(),
                forall|k: int|
                    0 <= k < (idx as int) ==> !(
                        (#[trigger] self.active_dibs@[k]).is_live_at_spec(self.clock)
                        && self.active_dibs@[k].holder != requester
                        && scopes_overlap_spec(self.active_dibs@[k].scope, scope)
                    ),
            decreases self.active_dibs.len() - idx,
        {
            let lease = self.active_dibs[idx];
            if lease.is_live_at(self.clock)
                && lease.holder != requester
                && scopes_overlap(lease.scope, scope)
            {
                assert(self.active_dibs@[idx as int].is_live_at_spec(self.clock));
                assert(self.active_dibs@[idx as int].holder != requester);
                assert(scopes_overlap_spec(self.active_dibs@[idx as int].scope, scope));
                return Err(BoardKernelError::DibsConflict {
                    holder: lease.holder,
                });
            }
            idx = idx + 1;
        }
        let next_clock = match self.clock.checked_next() {
            Ok(c) => c,
            Err(e) => return Err(e),
        };
        let expires_at = match next_clock.checked_add(ttl_watermarks) {
            Ok(exp) => exp,
            Err(e) => return Err(e),
        };
        let ghost prev_clock = self.clock;
        let ghost prev_leases = self.active_dibs@;
        let new_lease = DibsLease {
            holder: requester,
            scope,
            expires_at_watermark: expires_at,
        };
        self.active_dibs.push(new_lease);
        self.clock = next_clock;
        proof {
            let new_leases = self.active_dibs@;
            let old_len = prev_leases.len();
            assert(new_leases == prev_leases.push(new_lease));
            assert(new_leases.len() == old_len + 1);
            assert forall|i: int, j: int|
                0 <= i < new_leases.len()
                    && 0 <= j < new_leases.len()
                    && (#[trigger] new_leases[i]).is_live_at_spec(next_clock)
                    && (#[trigger] new_leases[j]).is_live_at_spec(next_clock)
                    && new_leases[i].holder != new_leases[j].holder
                implies !scopes_overlap_spec(new_leases[i].scope, new_leases[j].scope) by {
                if i < old_len && j < old_len {
                    assert(new_leases[i] == prev_leases[i]);
                    assert(new_leases[j] == prev_leases[j]);
                    assert(prev_leases[i].is_live_at_spec(prev_clock));
                    assert(prev_leases[j].is_live_at_spec(prev_clock));
                } else if i < old_len && j == old_len {
                    assert(new_leases[i] == prev_leases[i]);
                    assert(new_leases[j] == new_lease);
                    assert(prev_leases[i].is_live_at_spec(prev_clock));
                    assert(prev_leases[i].holder != requester);
                } else if i == old_len && j < old_len {
                    assert(new_leases[i] == new_lease);
                    assert(new_leases[j] == prev_leases[j]);
                    assert(prev_leases[j].is_live_at_spec(prev_clock));
                    assert(prev_leases[j].holder != requester);
                    assert(!scopes_overlap_spec(prev_leases[j].scope, scope));
                    lemma_scopes_overlap_symmetric(scope, prev_leases[j].scope);
                } else {
                    assert(new_leases[i] == new_lease);
                    assert(new_leases[j] == new_lease);
                }
            };
        }
        Ok(next_clock)
    }

    /// Drop active `DIBS` lease(s) matching exact `scope` and advance the monotonic board watermark.
    ///
    /// - Non-moderators are rejected with `BoardHalted` while `self.halted` is active.
    /// - Non-moderators attempting to drop a live lease on `scope` owned by `holder != caller`
    ///   are rejected with `DibsPermissionDenied { holder }`.
    /// - If no live lease on `scope` exists, returns `Err(DibsNotFound)`.
    /// - On `Ok(next_clock)`, advances `self.clock` by `+1`, preserves `self.inv()`, and guarantees
    ///   no live lease on exact `scope` remains at `final(self).clock`.
    pub fn drop_dibs(
        &mut self,
        caller: AgentId,
        is_moderator: bool,
        scope: TurfScope,
    ) -> (res: Result<Watermark, BoardKernelError>)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            res.is_err() ==> (
                *final(self) == *old(self)
                && final(self).clock == old(self).clock
                && final(self).halted == old(self).halted
                && final(self).active_dibs@ == old(self).active_dibs@
            ),
            (old(self).halted && !is_moderator) ==>
                res == Err::<Watermark, BoardKernelError>(BoardKernelError::BoardHalted),
            ((!old(self).halted || is_moderator)
                && !is_moderator
                && exists|j: int|
                    0 <= j < old(self).active_dibs@.len()
                        && (#[trigger] old(self).active_dibs@[j]).is_live_at_spec(old(self).clock)
                        && old(self).active_dibs@[j].scope == scope
                        && old(self).active_dibs@[j].holder != caller) ==> res.is_err(),
            res.is_ok() <==> (
                (!old(self).halted || is_moderator)
                && (is_moderator
                    || forall|j: int|
                        0 <= j < old(self).active_dibs@.len() ==> !(
                            (#[trigger] old(self).active_dibs@[j]).is_live_at_spec(old(self).clock)
                            && old(self).active_dibs@[j].scope == scope
                            && old(self).active_dibs@[j].holder != caller
                        ))
                && (exists|j: int|
                    0 <= j < old(self).active_dibs@.len()
                        && (#[trigger] old(self).active_dibs@[j]).is_live_at_spec(old(self).clock)
                        && old(self).active_dibs@[j].scope == scope
                        && (is_moderator || old(self).active_dibs@[j].holder == caller))
                && old(self).clock.0 < u64::MAX
            ),
            res.is_ok() ==> (
                res.unwrap().0 == old(self).clock.0 + 1
                && res.unwrap().0 > old(self).clock.0
                && final(self).clock == res.unwrap()
                && final(self).halted == old(self).halted
                && (forall|m: int|
                    0 <= m < final(self).active_dibs@.len() ==> exists|orig: int|
                        0 <= orig < old(self).active_dibs@.len()
                            && (#[trigger] final(self).active_dibs@[m])
                                == old(self).active_dibs@[orig])
                && forall|m: int|
                    0 <= m < final(self).active_dibs@.len()
                        && (#[trigger] final(self).active_dibs@[m]).is_live_at_spec(final(self).clock)
                        ==> final(self).active_dibs@[m].scope != scope
            ),
    {
        if self.halted && !is_moderator {
            return Err(BoardKernelError::BoardHalted);
        }
        if !is_moderator {
            let mut k: usize = 0;
            while k < self.active_dibs.len()
                invariant
                    *self == *old(self),
                    self.inv(),
                    !self.halted,
                    !is_moderator,
                    0 <= k <= self.active_dibs.len(),
                    forall|j: int|
                        0 <= j < (k as int) ==> !(
                            (#[trigger] self.active_dibs@[j]).is_live_at_spec(self.clock)
                            && self.active_dibs@[j].scope == scope
                            && self.active_dibs@[j].holder != caller
                        ),
                decreases self.active_dibs.len() - k,
            {
                let lease = self.active_dibs[k];
                if lease.is_live_at(self.clock) && lease.scope == scope && lease.holder != caller {
                    assert(self.active_dibs@[k as int].is_live_at_spec(self.clock));
                    assert(self.active_dibs@[k as int].scope == scope);
                    assert(self.active_dibs@[k as int].holder != caller);
                    return Err(BoardKernelError::DibsPermissionDenied {
                        holder: lease.holder,
                    });
                }
                k = k + 1;
            }
        }

        let mut found: bool = false;
        let mut s: usize = 0;
        while s < self.active_dibs.len()
            invariant
                *self == *old(self),
                self.inv(),
                !self.halted || is_moderator,
                is_moderator
                    || forall|j: int|
                        0 <= j < self.active_dibs@.len() ==> !(
                            (#[trigger] self.active_dibs@[j]).is_live_at_spec(self.clock)
                            && self.active_dibs@[j].scope == scope
                            && self.active_dibs@[j].holder != caller
                        ),
                0 <= s <= self.active_dibs.len(),
                found <==> exists|j: int|
                    0 <= j < (s as int)
                        && (#[trigger] self.active_dibs@[j]).is_live_at_spec(self.clock)
                        && self.active_dibs@[j].scope == scope
                        && (is_moderator || self.active_dibs@[j].holder == caller),
            decreases self.active_dibs.len() - s,
        {
            let lease = self.active_dibs[s];
            if lease.is_live_at(self.clock)
                && lease.scope == scope
                && (is_moderator || lease.holder == caller)
            {
                assert(self.active_dibs@[s as int].is_live_at_spec(self.clock));
                assert(self.active_dibs@[s as int].scope == scope);
                found = true;
            }
            s = s + 1;
        }
        if !found {
            return Err(BoardKernelError::DibsNotFound);
        }

        let next_clock = match self.clock.checked_next() {
            Ok(c) => c,
            Err(e) => return Err(e),
        };

        let old_clock = self.clock;
        let ghost prev_leases = self.active_dibs@;
        let mut kept: Vec<DibsLease> = Vec::new();
        let mut idx: usize = 0;
        while idx < self.active_dibs.len()
            invariant
                0 <= idx <= self.active_dibs.len(),
                old_clock == self.clock,
                prev_leases == self.active_dibs@,
                !is_moderator ==> forall|j: int|
                    0 <= j < prev_leases.len() ==> !(
                        (#[trigger] prev_leases[j]).is_live_at_spec(old_clock)
                        && prev_leases[j].scope == scope
                        && prev_leases[j].holder != caller
                    ),
                forall|m: int|
                    0 <= m < kept@.len() ==> exists|orig: int|
                        0 <= orig < (idx as int) && (#[trigger] kept@[m]) == prev_leases[orig],
                forall|m: int|
                    0 <= m < kept@.len() ==> !(
                        (#[trigger] kept@[m]).is_live_at_spec(old_clock)
                        && kept@[m].scope == scope
                    ),
            decreases self.active_dibs.len() - idx,
        {
            let lease = self.active_dibs[idx];
            let drop_this = lease.is_live_at(old_clock)
                && lease.scope == scope
                && (is_moderator || lease.holder == caller);
            if !drop_this {
                proof {
                    if lease.is_live_at_spec(old_clock) && lease.scope == scope {
                        assert(!is_moderator);
                        assert(prev_leases[idx as int] == lease);
                        assert(lease.holder != caller);
                        assert(false);
                    }
                }
                let ghost pre_kept = kept@;
                kept.push(lease);
                proof {
                    assert forall|m: int| 0 <= m < kept@.len() implies exists|orig: int|
                        0 <= orig < (idx as int + 1) && (#[trigger] kept@[m]) == prev_leases[orig] by {
                        if m < pre_kept.len() {
                            assert(kept@[m] == pre_kept[m]);
                            let orig = choose|orig: int|
                                0 <= orig < (idx as int) && pre_kept[m] == prev_leases[orig];
                            assert(0 <= orig < (idx as int + 1) && kept@[m] == prev_leases[orig]);
                        } else {
                            assert(kept@[m] == prev_leases[idx as int]);
                        }
                    };
                }
            }
            idx = idx + 1;
        }

        self.active_dibs = kept;
        self.clock = next_clock;
        proof {
            let new_leases = self.active_dibs@;
            assert forall|i: int, j: int|
                0 <= i < new_leases.len()
                    && 0 <= j < new_leases.len()
                    && (#[trigger] new_leases[i]).is_live_at_spec(next_clock)
                    && (#[trigger] new_leases[j]).is_live_at_spec(next_clock)
                    && new_leases[i].holder != new_leases[j].holder
                implies !scopes_overlap_spec(new_leases[i].scope, new_leases[j].scope) by {
                let orig_i = choose|orig: int|
                    0 <= orig < prev_leases.len() && new_leases[i] == prev_leases[orig];
                let orig_j = choose|orig: int|
                    0 <= orig < prev_leases.len() && new_leases[j] == prev_leases[orig];
                assert(prev_leases[orig_i].is_live_at_spec(old_clock));
                assert(prev_leases[orig_j].is_live_at_spec(old_clock));
            };
            assert forall|m: int|
                0 <= m < new_leases.len()
                    && (#[trigger] new_leases[m]).is_live_at_spec(next_clock)
                implies new_leases[m].scope != scope by {
                assert(new_leases[m].is_live_at_spec(old_clock));
            };
        }
        Ok(next_clock)
    }

    /// Set or clear emergency board-wide `HALT` and advance the monotonic board watermark.
    ///
    /// - Any authenticated agent may pull emergency `HALT` (`halted == true`).
    /// - **Only a moderator** may `UNHALT` (`!halted && !is_moderator ==> Err(ModeratorRequired)`).
    pub fn set_halt(
        &mut self,
        is_moderator: bool,
        halted: bool,
    ) -> (res: Result<Watermark, BoardKernelError>)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            res.is_err() ==> (
                *final(self) == *old(self)
                && final(self).clock == old(self).clock
                && final(self).halted == old(self).halted
                && final(self).active_dibs@ == old(self).active_dibs@
            ),
            (!halted && !is_moderator) ==>
                res == Err::<Watermark, BoardKernelError>(BoardKernelError::ModeratorRequired),
            ((halted || is_moderator) && old(self).clock.0 == u64::MAX) ==>
                res == Err::<Watermark, BoardKernelError>(BoardKernelError::ClockOverflow),
            res.is_ok() <==> (
                (halted || is_moderator)
                && old(self).clock.0 < u64::MAX
            ),
            res.is_ok() ==> (
                res.unwrap().0 == old(self).clock.0 + 1
                && res.unwrap().0 > old(self).clock.0
                && final(self).clock == res.unwrap()
                && final(self).halted == halted
                && final(self).active_dibs@ == old(self).active_dibs@
            ),
    {
        if !halted && !is_moderator {
            return Err(BoardKernelError::ModeratorRequired);
        }
        let next_clock = match self.clock.checked_next() {
            Ok(c) => c,
            Err(e) => return Err(e),
        };
        let ghost prev_clock = self.clock;
        self.clock = next_clock;
        self.halted = halted;
        proof {
            lemma_clock_advance_preserves_dibs_exclusivity(
                self.active_dibs@,
                prev_clock,
                next_clock,
            );
        }
        Ok(next_clock)
    }

    /// Advance the governance board watermark clock by `+1` (e.g., on an ordinary board post),
    /// preserving `self.inv()` and allowing TTL-bounded `DIBS` leases to naturally expire.
    pub fn advance_clock(&mut self) -> (res: Result<Watermark, BoardKernelError>)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            old(self).clock.0 == u64::MAX ==> (
                res == Err::<Watermark, BoardKernelError>(BoardKernelError::ClockOverflow)
                && *final(self) == *old(self)
            ),
            old(self).clock.0 < u64::MAX ==> (
                res == Ok::<Watermark, BoardKernelError>(
                    Watermark((old(self).clock.0 + 1) as u64)
                )
                && final(self).clock == res.unwrap()
                && final(self).halted == old(self).halted
                && final(self).active_dibs@ == old(self).active_dibs@
            ),
    {
        let next_clock = match self.clock.checked_next() {
            Ok(c) => c,
            Err(e) => return Err(e),
        };
        let ghost prev_clock = self.clock;
        self.clock = next_clock;
        proof {
            lemma_clock_advance_preserves_dibs_exclusivity(
                self.active_dibs@,
                prev_clock,
                next_clock,
            );
        }
        Ok(next_clock)
    }
}

// ============================================================================
// Machine-Checked Theorems 1 & 2 (Direct `turf.rs` Entry Points)
// ============================================================================

/// **Theorem 1 (`HALT` Soundness)**:
/// Whenever `state.halted && !is_moderator`, `evaluate_may_write` NEVER returns `Allowed`
/// (it unconditionally returns `WriteGateDecision::BlockedByHalt`).
pub fn theorem_1_halt_blocks_non_moderator_writes(
    state: &BoardGovernanceState,
    writer: AgentId,
    is_moderator: bool,
    target: TurfScope,
) -> (res: WriteGateDecision)
    requires
        state.halted,
        !is_moderator,
    ensures
        res == WriteGateDecision::BlockedByHalt,
        res != WriteGateDecision::Allowed,
{
    state.evaluate_may_write(writer, is_moderator, target)
}

/// **Theorem 2a (`DIBS` Turf Mutual Exclusion in `state.inv()`)**:
/// Under `state.inv()`, no two distinct agents `a != b` can ever simultaneously hold live
/// overlapping `DibsLease`s at `state.clock`.
pub proof fn theorem_2_inv_excludes_overlapping_live_dibs(
    state: &BoardGovernanceState,
    i: int,
    j: int,
)
    requires
        state.inv(),
        0 <= i < state.active_dibs@.len(),
        0 <= j < state.active_dibs@.len(),
        state.active_dibs@[i].is_live_at_spec(state.clock),
        state.active_dibs@[j].is_live_at_spec(state.clock),
        state.active_dibs@[i].holder != state.active_dibs@[j].holder,
    ensures
        !scopes_overlap_spec(state.active_dibs@[i].scope, state.active_dibs@[j].scope),
{
}

/// **Theorem 2b (`DIBS` Turf Mutual Exclusion on `evaluate_may_write`)**:
/// Under `state.inv()`, for any two distinct non-moderator agents `a != b` and any two overlapping
/// scopes `scopes_overlap_spec(s1, s2)`, if `a` holds a live `DibsLease` on `s1` at `state.clock`,
/// then `state.evaluate_may_write(b, false, s2)` NEVER returns `WriteGateDecision::Allowed`.
pub fn theorem_2_dibs_turf_mutual_exclusion(
    state: &BoardGovernanceState,
    _a: AgentId,
    b: AgentId,
    _s1: TurfScope,
    s2: TurfScope,
    _lease_idx: usize,
) -> (res: WriteGateDecision)
    requires
        state.inv(),
        _a != b,
        scopes_overlap_spec(_s1, s2),
        (_lease_idx as int) < state.active_dibs@.len(),
        state.active_dibs@[_lease_idx as int].holder == _a,
        state.active_dibs@[_lease_idx as int].scope == _s1,
        state.active_dibs@[_lease_idx as int].is_live_at_spec(state.clock),
    ensures
        res != WriteGateDecision::Allowed,
{
    proof {
        assert(state.active_dibs@[_lease_idx as int].is_live_at_spec(state.clock));
        assert(state.active_dibs@[_lease_idx as int].holder != b);
        assert(scopes_overlap_spec(state.active_dibs@[_lease_idx as int].scope, s2));
        assert(has_foreign_live_overlapping_dibs_spec(
            state.active_dibs@,
            state.clock,
            b,
            s2,
        ));
    }
    state.evaluate_may_write(b, false, s2)
}

} // verus!
