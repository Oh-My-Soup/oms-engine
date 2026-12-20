use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::std_specs::cmp::PartialEqSpecImpl;

pub use crate::types::{BeliefEpoch, BeliefId, MnemopiKernelError, SubjectSlotHash};

verus! {

/// Maximum confidence basis points (`10_000 bp == 100.00%`).
pub const MAX_CONFIDENCE_BP: u16 = 10_000;

/// Lifecycle state of an asserted belief in [`BeliefLedgerState`] (RFC-0001 §3.1, §7 Phase 4).
#[derive(Debug, Clone, Copy)]
pub enum BeliefStatus {
    /// Currently authoritative, uncontested belief eligible for active recall.
    Active,
    /// Explicitly refuted by a strictly newer belief `by_belief` at `at_epoch`.
    Contradicted {
        by_belief: BeliefId,
        at_epoch: BeliefEpoch,
    },
    /// Replaced on the same `SubjectSlotHash` by a strictly newer belief `by_belief` at `at_epoch`.
    Superseded {
        by_belief: BeliefId,
        at_epoch: BeliefEpoch,
    },
    /// Explicitly withdrawn at `at_epoch` without asserting a replacement claim.
    Retracted {
        at_epoch: BeliefEpoch,
    },
}

impl BeliefStatus {
    /// Pure specification: returns `true` iff `self == BeliefStatus::Active`.
    pub open spec fn is_active_spec(self) -> bool {
        match self {
            BeliefStatus::Active => true,
            BeliefStatus::Contradicted { .. }
            | BeliefStatus::Superseded { .. }
            | BeliefStatus::Retracted { .. } => false,
        }
    }

    /// Pure specification: returns `true` iff `self` is `BeliefStatus::Contradicted`.
    pub open spec fn is_contradicted_spec(self) -> bool {
        match self {
            BeliefStatus::Contradicted { .. } => true,
            _ => false,
        }
    }

    /// Pure specification: returns `true` iff `self` is `BeliefStatus::Superseded`.
    pub open spec fn is_superseded_spec(self) -> bool {
        match self {
            BeliefStatus::Superseded { .. } => true,
            _ => false,
        }
    }

    /// Pure specification: returns `true` iff `self` is `BeliefStatus::Retracted`.
    pub open spec fn is_retracted_spec(self) -> bool {
        match self {
            BeliefStatus::Retracted { .. } => true,
            _ => false,
        }
    }

    /// Pure specification: returns `true` iff `self` must be suppressed from active recall.
    pub open spec fn is_suppressed_spec(self) -> bool {
        !self.is_active_spec()
    }

    /// Pure specification: causal reference `by_belief` if `Contradicted` or `Superseded`.
    pub open spec fn successor_id_spec(self) -> Option<BeliefId> {
        match self {
            BeliefStatus::Contradicted { by_belief, .. } => Some(by_belief),
            BeliefStatus::Superseded { by_belief, .. } => Some(by_belief),
            BeliefStatus::Active | BeliefStatus::Retracted { .. } => None,
        }
    }

    /// Checked runtime predicate: `true` iff `self` is `BeliefStatus::Active`.
    pub fn is_active(self) -> (res: bool)
        ensures
            res == self.is_active_spec(),
    {
        match self {
            BeliefStatus::Active => true,
            BeliefStatus::Contradicted { .. }
            | BeliefStatus::Superseded { .. }
            | BeliefStatus::Retracted { .. } => false,
        }
    }

    /// Checked runtime predicate: `true` iff `self` is contradicted, superseded, or retracted.
    pub fn is_suppressed(self) -> (res: bool)
        ensures
            res == self.is_suppressed_spec(),
    {
        !self.is_active()
    }

    /// Checked runtime accessor for causal successor `BeliefId` when contradicted or superseded.
    pub fn successor_id(self) -> (res: Option<BeliefId>)
        ensures
            res == self.successor_id_spec(),
    {
        match self {
            BeliefStatus::Contradicted { by_belief, .. } => Some(by_belief),
            BeliefStatus::Superseded { by_belief, .. } => Some(by_belief),
            BeliefStatus::Active | BeliefStatus::Retracted { .. } => None,
        }
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for BeliefStatus {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for BeliefStatus {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (BeliefStatus::Active, BeliefStatus::Active) => true,
            (
                BeliefStatus::Contradicted { by_belief: b1, at_epoch: e1 },
                BeliefStatus::Contradicted { by_belief: b2, at_epoch: e2 },
            ) => *b1 == *b2 && *e1 == *e2,
            (
                BeliefStatus::Superseded { by_belief: b1, at_epoch: e1 },
                BeliefStatus::Superseded { by_belief: b2, at_epoch: e2 },
            ) => *b1 == *b2 && *e1 == *e2,
            (
                BeliefStatus::Retracted { at_epoch: e1 },
                BeliefStatus::Retracted { at_epoch: e2 },
            ) => *e1 == *e2,
            _ => false,
        }
    }
}

impl Eq for BeliefStatus {}

/// Single belief record stored in [`BeliefLedgerState`].
#[derive(Debug, Clone, Copy)]
pub struct BeliefEntry {
    pub id: BeliefId,
    pub subject_slot: SubjectSlotHash,
    pub created_epoch: BeliefEpoch,
    pub updated_epoch: BeliefEpoch,
    pub status: BeliefStatus,
    pub confidence_bp: u16,
}

impl BeliefEntry {
    /// Pure specification: entry-local causal & status consistency against `ledger_len`.
    /// Every `Contradicted` or `Superseded` status points forward (`by_belief.0 > self.id.0`)
    /// to an in-range `BeliefId` (`by_belief.0 <= ledger_len`), preventing causal cycles.
    pub open spec fn status_well_formed_spec(self, ledger_len: nat) -> bool {
        match self.status {
            BeliefStatus::Active => true,
            BeliefStatus::Contradicted { by_belief, at_epoch } => {
                &&& by_belief.0 > self.id.0
                &&& (by_belief.0 as nat) <= ledger_len
                &&& at_epoch == self.updated_epoch
            }
            BeliefStatus::Superseded { by_belief, at_epoch } => {
                &&& by_belief.0 > self.id.0
                &&& (by_belief.0 as nat) <= ledger_len
                &&& at_epoch == self.updated_epoch
            }
            BeliefStatus::Retracted { at_epoch } => {
                at_epoch == self.updated_epoch
            }
        }
    }

    /// Checked runtime predicate mirroring `status_well_formed_spec`.
    pub fn check_status_well_formed(&self, ledger_len: u64) -> (res: bool)
        ensures
            res == self.status_well_formed_spec(ledger_len as nat),
    {
        match self.status {
            BeliefStatus::Active => true,
            BeliefStatus::Contradicted { by_belief, at_epoch } => {
                by_belief.0 > self.id.0
                    && by_belief.0 <= ledger_len
                    && at_epoch == self.updated_epoch
            }
            BeliefStatus::Superseded { by_belief, at_epoch } => {
                by_belief.0 > self.id.0
                    && by_belief.0 <= ledger_len
                    && at_epoch == self.updated_epoch
            }
            BeliefStatus::Retracted { at_epoch } => {
                at_epoch == self.updated_epoch
            }
        }
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for BeliefEntry {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for BeliefEntry {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        self.id == other.id
            && self.subject_slot == other.subject_slot
            && self.created_epoch == other.created_epoch
            && self.updated_epoch == other.updated_epoch
            && self.status == other.status
            && self.confidence_bp == other.confidence_bp
    }
}

impl Eq for BeliefEntry {}

/// Verified Mnemopi Belief Ledger state machine enforcing monotonic IDs, causal epoch bounds,
/// acyclic supersession/contradiction chains, single active belief per `SubjectSlotHash`,
/// and recall suppression of non-active beliefs.
#[derive(Debug, Clone)]
pub struct BeliefLedgerState {
    pub current_epoch: BeliefEpoch,
    pub entries: Vec<BeliefEntry>,
}

impl BeliefLedgerState {
    /// Per-entry inductive invariant predicate at 0-based index `i` in a ledger of length `len`
    /// and logical clock `epoch`.
    pub open spec fn entry_inv_at(entry: BeliefEntry, i: int, len: nat, epoch: BeliefEpoch) -> bool {
        &&& (entry.id.0 as int) == i + 1
        &&& entry.confidence_bp <= MAX_CONFIDENCE_BP
        &&& entry.created_epoch.0 <= entry.updated_epoch.0
        &&& entry.updated_epoch.0 <= epoch.0
        &&& entry.status_well_formed_spec(len)
    }

    /// Inductive state invariant for [`BeliefLedgerState`]:
    /// 1. `entries.len() <= u64::MAX`,
    /// 2. Strictly increasing contiguous 1-based IDs (`entries[i].id.0 == i + 1`),
    /// 3. Bounded confidence (`confidence_bp <= 10_000`) and ordered epochs (`created <= updated <= current`),
    /// 4. Acyclic forward-only `by_belief` references (`entry.id.0 < by_belief.0 <= entries.len()`),
    /// 5. **Single Active Uncontested Slot Invariant**: at most one `Active` entry per `SubjectSlotHash`.
    pub open spec fn inv(&self) -> bool {
        &&& (self.entries@.len() as int) <= (u64::MAX as int)
        &&& (forall|i: int| #![trigger self.entries@[i]]
            0 <= i < self.entries@.len() ==> Self::entry_inv_at(
                self.entries@[i],
                i,
                self.entries@.len(),
                self.current_epoch,
            ))
        &&& (forall|i: int, j: int|
            #![trigger self.entries@[i], self.entries@[j]]
            0 <= i < j < self.entries@.len()
                && self.entries@[i].subject_slot == self.entries@[j].subject_slot
                ==> !(self.entries@[i].status.is_active_spec()
                    && self.entries@[j].status.is_active_spec()))
    }

    /// Construct an empty [`BeliefLedgerState`] at `initial_epoch`.
    pub fn new(initial_epoch: BeliefEpoch) -> (res: Self)
        ensures
            res.inv(),
            res.current_epoch == initial_epoch,
            res.entries@.len() == 0,
    {
        BeliefLedgerState {
            current_epoch: initial_epoch,
            entries: Vec::new(),
        }
    }

    /// Executable runtime invariant checker matching `self.inv()`.
    pub fn check_inv(&self) -> (res: bool)
        ensures
            res == self.inv(),
    {
        let len: usize = self.entries.len();
        if (len as u128) > (u64::MAX as u128) {
            return false;
        }
        let len_u64: u64 = len as u64;

        let mut idx: usize = 0;
        while idx < len
            invariant
                len == self.entries@.len(),
                (len as int) <= (u64::MAX as int),
                len_u64 as nat == self.entries@.len(),
                0 <= idx <= len,
                forall|k: int| #![trigger self.entries@[k]]
                    0 <= k < (idx as int) ==> Self::entry_inv_at(
                        self.entries@[k],
                        k,
                        self.entries@.len(),
                        self.current_epoch,
                    ),
            decreases len - idx,
        {
            let e = self.entries[idx];
            let expected_id: u64 = (idx as u64) + 1;
            let ok = e.id.0 == expected_id
                && e.confidence_bp <= MAX_CONFIDENCE_BP
                && e.created_epoch.0 <= e.updated_epoch.0
                && e.updated_epoch.0 <= self.current_epoch.0
                && e.check_status_well_formed(len_u64);
            if !ok {
                assert(!Self::entry_inv_at(
                    self.entries@[idx as int],
                    idx as int,
                    self.entries@.len(),
                    self.current_epoch,
                ));
                return false;
            }
            idx = idx + 1;
        }

        let mut i: usize = 0;
        while i < len
            invariant
                len == self.entries@.len(),
                (len as int) <= (u64::MAX as int),
                0 <= i <= len,
                forall|k: int| #![trigger self.entries@[k]]
                    0 <= k < self.entries@.len() ==> Self::entry_inv_at(
                        self.entries@[k],
                        k,
                        self.entries@.len(),
                        self.current_epoch,
                    ),
                forall|p: int, q: int|
                    #![trigger self.entries@[p], self.entries@[q]]
                    0 <= p < (i as int) && p < q < self.entries@.len()
                        && self.entries@[p].subject_slot == self.entries@[q].subject_slot
                        ==> !(self.entries@[p].status.is_active_spec()
                            && self.entries@[q].status.is_active_spec()),
            decreases len - i,
        {
            let mut j: usize = i + 1;
            while j < len
                invariant
                    len == self.entries@.len(),
                    0 <= i < len,
                    i + 1 <= j <= len,
                    forall|q: int|
                        #![trigger self.entries@[q]]
                        (i as int) < q < (j as int)
                            && self.entries@[i as int].subject_slot == self.entries@[q].subject_slot
                            ==> !(self.entries@[i as int].status.is_active_spec()
                                && self.entries@[q].status.is_active_spec()),
                decreases len - j,
            {
                if self.entries[i].subject_slot == self.entries[j].subject_slot
                    && self.entries[i].status.is_active()
                    && self.entries[j].status.is_active()
                {
                    return false;
                }
                j = j + 1;
            }
            i = i + 1;
        }

        true
    }

    /// Checked monotonic logical clock advance (`current_epoch += 1`), preserving `inv()`.
    pub fn advance_epoch(&mut self) -> (res: Result<BeliefEpoch, MnemopiKernelError>)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).entries@ == old(self).entries@,
            res.is_err() ==> *final(self) == *old(self),
            old(self).current_epoch.0 == u64::MAX ==> (
                res == Err::<BeliefEpoch, MnemopiKernelError>(MnemopiKernelError::CounterOverflow)
                && final(self).current_epoch == old(self).current_epoch
            ),
            old(self).current_epoch.0 < u64::MAX ==> (
                res == Ok::<BeliefEpoch, MnemopiKernelError>(BeliefEpoch((old(self).current_epoch.0 + 1) as u64))
                && final(self).current_epoch == res.unwrap()
            ),
    {
        let next = match self.current_epoch.checked_next() {
            Ok(ep) => ep,
            Err(err) => return Err(err),
        };
        self.current_epoch = next;
        Ok(next)
    }

    /// Look up a [`BeliefEntry`] by 1-based [`BeliefId`] in `O(1)` time.
    pub fn get_belief(&self, id: BeliefId) -> (res: Option<BeliefEntry>)
        requires
            self.inv(),
        ensures
            (id.0 == 0 || (id.0 as int) > self.entries@.len()) ==> res.is_none(),
            (1 <= (id.0 as int) <= self.entries@.len()) ==> (
                res == Some(self.entries@[(id.0 - 1) as int])
                && res.unwrap().id == id
            ),
    {
        let len = self.entries.len();
        if id.0 == 0 || (id.0 as u128) > (len as u128) {
            return None;
        }
        let idx: usize = (id.0 - 1) as usize;
        Some(self.entries[idx])
    }

    /// Return the unique `Active` belief for `subject_slot`, if one exists.
    pub fn active_belief_for_slot(&self, subject_slot: SubjectSlotHash) -> (res: Option<BeliefEntry>)
        requires
            self.inv(),
        ensures
            res.is_none() ==> (forall|i: int| #![trigger self.entries@[i]]
                0 <= i < self.entries@.len() && self.entries@[i].subject_slot == subject_slot
                    ==> !self.entries@[i].status.is_active_spec()),
            res.is_some() ==> {
                let e = res.unwrap();
                &&& 1 <= (e.id.0 as int) <= self.entries@.len()
                &&& self.entries@[(e.id.0 - 1) as int] == e
                &&& e.subject_slot == subject_slot
                &&& e.status == BeliefStatus::Active
                &&& (forall|i: int| #![trigger self.entries@[i]]
                    0 <= i < self.entries@.len()
                        && self.entries@[i].subject_slot == subject_slot
                        && self.entries@[i].status.is_active_spec()
                        ==> i == (e.id.0 - 1) as int)
            },
    {
        let len = self.entries.len();
        let mut idx: usize = 0;
        while idx < len
            invariant
                self.inv(),
                len == self.entries@.len(),
                0 <= idx <= len,
                forall|k: int| #![trigger self.entries@[k]]
                    0 <= k < (idx as int) && self.entries@[k].subject_slot == subject_slot
                        ==> !self.entries@[k].status.is_active_spec(),
            decreases len - idx,
        {
            let e = self.entries[idx];
            if e.subject_slot == subject_slot && e.status.is_active() {
                proof {
                    assert(Self::entry_inv_at(
                        self.entries@[idx as int],
                        idx as int,
                        self.entries@.len(),
                        self.current_epoch,
                    ));
                    assert forall|k: int|
                        #![trigger self.entries@[k]]
                        0 <= k < self.entries@.len()
                            && self.entries@[k].subject_slot == subject_slot
                            && self.entries@[k].status.is_active_spec()
                        implies k == (e.id.0 - 1) as int by
                    {
                        if k < (idx as int) {
                            assert(!self.entries@[k].status.is_active_spec());
                        } else if k > (idx as int) {
                            assert(!(self.entries@[idx as int].status.is_active_spec()
                                && self.entries@[k].status.is_active_spec()));
                        }
                    };
                }
                return Some(e);
            }
            idx = idx + 1;
        }
        None
    }

    /// Assert a new belief on `subject_slot` with `confidence_bp <= 10_000`.
    /// Automatically marks any prior `Active` entry on `subject_slot` as
    /// `BeliefStatus::Superseded { by_belief: new_id, at_epoch: next_epoch }`,
    /// preserving `inv()` and the **Single Active Uncontested Slot Invariant**.
    pub fn assert_superseding_belief(
        &mut self,
        subject_slot: SubjectSlotHash,
        confidence_bp: u16,
    ) -> (res: Result<BeliefId, MnemopiKernelError>)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            confidence_bp > MAX_CONFIDENCE_BP ==> (
                res == Err::<BeliefId, MnemopiKernelError>(MnemopiKernelError::InvalidConfidenceBp)
                && *final(self) == *old(self)
            ),
            (confidence_bp <= MAX_CONFIDENCE_BP
                && old(self).entries@.len() < (usize::MAX as nat)
                && (old(self).entries@.len() as int) < (u64::MAX as int)
                && old(self).current_epoch.0 < u64::MAX) ==> res.is_ok(),
            res.is_err() ==> *final(self) == *old(self),
            res.is_ok() ==> {
                let new_id = res.unwrap();
                let old_len = old(self).entries@.len();
                let next_epoch = final(self).current_epoch;
                &&& confidence_bp <= MAX_CONFIDENCE_BP
                &&& (new_id.0 as int) == old_len + 1
                &&& next_epoch.0 == old(self).current_epoch.0 + 1
                &&& final(self).entries@.len() == old_len + 1
                &&& final(self).entries@[old_len as int] == (BeliefEntry {
                    id: new_id,
                    subject_slot,
                    created_epoch: next_epoch,
                    updated_epoch: next_epoch,
                    status: BeliefStatus::Active,
                    confidence_bp,
                })
                &&& (forall|i: int| #![trigger final(self).entries@[i]]
                    0 <= i < old_len ==> (
                        if old(self).entries@[i].subject_slot == subject_slot
                            && old(self).entries@[i].status.is_active_spec()
                        {
                            final(self).entries@[i] == (BeliefEntry {
                                status: BeliefStatus::Superseded {
                                    by_belief: new_id,
                                    at_epoch: next_epoch,
                                },
                                updated_epoch: next_epoch,
                                ..old(self).entries@[i]
                            })
                        } else {
                            final(self).entries@[i] == old(self).entries@[i]
                        }
                    ))
                &&& (forall|i: int| #![trigger final(self).entries@[i]]
                    0 <= i < final(self).entries@.len()
                        && final(self).entries@[i].subject_slot == subject_slot
                        && final(self).entries@[i].status.is_active_spec()
                        ==> i == old_len as int)
            },
    {
        if confidence_bp > MAX_CONFIDENCE_BP {
            return Err(MnemopiKernelError::InvalidConfidenceBp);
        }
        let len: usize = self.entries.len();
        if len == usize::MAX
            || (len as u128) >= (u64::MAX as u128)
            || self.current_epoch.0 == u64::MAX
        {
            return Err(MnemopiKernelError::CounterOverflow);
        }

        let next_epoch = BeliefEpoch(self.current_epoch.0 + 1);
        let new_id = BeliefId((len as u64) + 1);

        let mut idx: usize = 0;
        while idx < len
            invariant
                old(self).inv(),
                self.current_epoch == old(self).current_epoch,
                len == old(self).entries@.len(),
                self.entries@.len() == len,
                (len as int) < (u64::MAX as int),
                (new_id.0 as int) == (len as int) + 1,
                next_epoch.0 == old(self).current_epoch.0 + 1,
                0 <= idx <= len,
                forall|k: int| #![trigger self.entries@[k]]
                    0 <= k < (idx as int) ==> (
                        if old(self).entries@[k].subject_slot == subject_slot
                            && old(self).entries@[k].status.is_active_spec()
                        {
                            self.entries@[k] == (BeliefEntry {
                                status: BeliefStatus::Superseded {
                                    by_belief: new_id,
                                    at_epoch: next_epoch,
                                },
                                updated_epoch: next_epoch,
                                ..old(self).entries@[k]
                            })
                        } else {
                            self.entries@[k] == old(self).entries@[k]
                        }
                    ),
                forall|k: int| #![trigger self.entries@[k]]
                    (idx as int) <= k < (len as int) ==> self.entries@[k] == old(self).entries@[k],
            decreases len - idx,
        {
            let e = self.entries[idx];
            if e.subject_slot == subject_slot && e.status.is_active() {
                let updated = BeliefEntry {
                    id: e.id,
                    subject_slot: e.subject_slot,
                    created_epoch: e.created_epoch,
                    updated_epoch: next_epoch,
                    status: BeliefStatus::Superseded {
                        by_belief: new_id,
                        at_epoch: next_epoch,
                    },
                    confidence_bp: e.confidence_bp,
                };
                self.entries.set(idx, updated);
            }
            idx = idx + 1;
        }

        let new_entry = BeliefEntry {
            id: new_id,
            subject_slot,
            created_epoch: next_epoch,
            updated_epoch: next_epoch,
            status: BeliefStatus::Active,
            confidence_bp,
        };
        self.entries.push(new_entry);
        self.current_epoch = next_epoch;

        proof {
            let new_len: nat = self.entries@.len();
            assert(new_len == (len as nat) + 1);

            assert forall|i: int| #![trigger self.entries@[i]]
                0 <= i < self.entries@.len() implies Self::entry_inv_at(
                    self.entries@[i],
                    i,
                    new_len,
                    self.current_epoch,
                ) by
            {
                if i < (len as int) {
                    assert(Self::entry_inv_at(
                        old(self).entries@[i],
                        i,
                        len as nat,
                        old(self).current_epoch,
                    ));
                }
            };

            assert forall|i: int, j: int|
                #![trigger self.entries@[i], self.entries@[j]]
                0 <= i < j < self.entries@.len()
                    && self.entries@[i].subject_slot == self.entries@[j].subject_slot
                implies !(self.entries@[i].status.is_active_spec()
                    && self.entries@[j].status.is_active_spec()) by
            {
                if j < (len as int) {
                    assert(self.entries@[i].subject_slot == old(self).entries@[i].subject_slot);
                    assert(self.entries@[j].subject_slot == old(self).entries@[j].subject_slot);
                    if self.entries@[i].status.is_active_spec() {
                        assert(old(self).entries@[i].status.is_active_spec());
                    }
                    if self.entries@[j].status.is_active_spec() {
                        assert(old(self).entries@[j].status.is_active_spec());
                    }
                } else {
                    assert(j == (len as int));
                    assert(self.entries@[j].subject_slot == subject_slot);
                    assert(self.entries@[i].subject_slot == old(self).entries@[i].subject_slot);
                    if old(self).entries@[i].status.is_active_spec() {
                        assert(!self.entries@[i].status.is_active_spec());
                    }
                }
            };
        }

        Ok(new_id)
    }

    /// Assert a new belief on `subject_slot` that explicitly contradicts an existing `Active`
    /// belief `contradicted_id`. Marks `contradicted_id` as `BeliefStatus::Contradicted` by `new_id`,
    /// supersedes any remaining active belief on `subject_slot` (if `subject_slot` differs),
    /// and appends the new `Active` belief while preserving `inv()`.
    pub fn assert_contradicting_belief(
        &mut self,
        contradicted_id: BeliefId,
        subject_slot: SubjectSlotHash,
        confidence_bp: u16,
    ) -> (res: Result<BeliefId, MnemopiKernelError>)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            res.is_err() ==> *final(self) == *old(self),
            (confidence_bp <= MAX_CONFIDENCE_BP
                && 1 <= (contradicted_id.0 as int) <= old(self).entries@.len()
                && old(self).entries@[(contradicted_id.0 - 1) as int].status.is_active_spec()
                && old(self).entries@.len() < (usize::MAX as nat)
                && (old(self).entries@.len() as int) < (u64::MAX as int)
                && old(self).current_epoch.0 < u64::MAX) ==> res.is_ok(),
            res.is_ok() ==> {
                let new_id = res.unwrap();
                let old_len = old(self).entries@.len();
                let target_idx = (contradicted_id.0 - 1) as int;
                let next_epoch = final(self).current_epoch;
                &&& confidence_bp <= MAX_CONFIDENCE_BP
                &&& 1 <= (contradicted_id.0 as int) <= old_len
                &&& old(self).entries@[target_idx].status.is_active_spec()
                &&& (new_id.0 as int) == old_len + 1
                &&& new_id.0 > contradicted_id.0
                &&& next_epoch.0 == old(self).current_epoch.0 + 1
                &&& final(self).entries@.len() == old_len + 1
                &&& final(self).entries@[target_idx].status == (BeliefStatus::Contradicted {
                    by_belief: new_id,
                    at_epoch: next_epoch,
                })
                &&& final(self).entries@[old_len as int] == (BeliefEntry {
                    id: new_id,
                    subject_slot,
                    created_epoch: next_epoch,
                    updated_epoch: next_epoch,
                    status: BeliefStatus::Active,
                    confidence_bp,
                })
                &&& (forall|i: int| #![trigger final(self).entries@[i]]
                    0 <= i < old_len && i != target_idx ==> (
                        if old(self).entries@[i].subject_slot == subject_slot
                            && old(self).entries@[i].status.is_active_spec()
                        {
                            final(self).entries@[i] == (BeliefEntry {
                                status: BeliefStatus::Superseded {
                                    by_belief: new_id,
                                    at_epoch: next_epoch,
                                },
                                updated_epoch: next_epoch,
                                ..old(self).entries@[i]
                            })
                        } else {
                            final(self).entries@[i] == old(self).entries@[i]
                        }
                    ))
            },
    {
        if confidence_bp > MAX_CONFIDENCE_BP {
            return Err(MnemopiKernelError::InvalidConfidenceBp);
        }
        let len: usize = self.entries.len();
        if contradicted_id.0 == 0 || (contradicted_id.0 as u128) > (len as u128) {
            return Err(MnemopiKernelError::BeliefNotFound);
        }
        let target_idx: usize = (contradicted_id.0 - 1) as usize;
        if !self.entries[target_idx].status.is_active() {
            return Err(MnemopiKernelError::BeliefNotActive);
        }
        if len == usize::MAX
            || (len as u128) >= (u64::MAX as u128)
            || self.current_epoch.0 == u64::MAX
        {
            return Err(MnemopiKernelError::CounterOverflow);
        }

        let next_epoch = BeliefEpoch(self.current_epoch.0 + 1);
        let new_id = BeliefId((len as u64) + 1);

        let mut idx: usize = 0;
        while idx < len
            invariant
                old(self).inv(),
                self.current_epoch == old(self).current_epoch,
                len == old(self).entries@.len(),
                self.entries@.len() == len,
                0 <= target_idx < len,
                (target_idx as int) == (contradicted_id.0 - 1) as int,
                old(self).entries@[target_idx as int].status.is_active_spec(),
                (len as int) < (u64::MAX as int),
                (new_id.0 as int) == (len as int) + 1,
                next_epoch.0 == old(self).current_epoch.0 + 1,
                0 <= idx <= len,
                forall|k: int| #![trigger self.entries@[k]]
                    0 <= k < (idx as int) ==> (
                        if k == (target_idx as int) {
                            self.entries@[k] == (BeliefEntry {
                                status: BeliefStatus::Contradicted {
                                    by_belief: new_id,
                                    at_epoch: next_epoch,
                                },
                                updated_epoch: next_epoch,
                                ..old(self).entries@[k]
                            })
                        } else if old(self).entries@[k].subject_slot == subject_slot
                            && old(self).entries@[k].status.is_active_spec()
                        {
                            self.entries@[k] == (BeliefEntry {
                                status: BeliefStatus::Superseded {
                                    by_belief: new_id,
                                    at_epoch: next_epoch,
                                },
                                updated_epoch: next_epoch,
                                ..old(self).entries@[k]
                            })
                        } else {
                            self.entries@[k] == old(self).entries@[k]
                        }
                    ),
                forall|k: int| #![trigger self.entries@[k]]
                    (idx as int) <= k < (len as int) ==> self.entries@[k] == old(self).entries@[k],
            decreases len - idx,
        {
            let e = self.entries[idx];
            if idx == target_idx {
                let updated = BeliefEntry {
                    id: e.id,
                    subject_slot: e.subject_slot,
                    created_epoch: e.created_epoch,
                    updated_epoch: next_epoch,
                    status: BeliefStatus::Contradicted {
                        by_belief: new_id,
                        at_epoch: next_epoch,
                    },
                    confidence_bp: e.confidence_bp,
                };
                self.entries.set(idx, updated);
            } else if e.subject_slot == subject_slot && e.status.is_active() {
                let updated = BeliefEntry {
                    id: e.id,
                    subject_slot: e.subject_slot,
                    created_epoch: e.created_epoch,
                    updated_epoch: next_epoch,
                    status: BeliefStatus::Superseded {
                        by_belief: new_id,
                        at_epoch: next_epoch,
                    },
                    confidence_bp: e.confidence_bp,
                };
                self.entries.set(idx, updated);
            }
            idx = idx + 1;
        }

        let new_entry = BeliefEntry {
            id: new_id,
            subject_slot,
            created_epoch: next_epoch,
            updated_epoch: next_epoch,
            status: BeliefStatus::Active,
            confidence_bp,
        };
        self.entries.push(new_entry);
        self.current_epoch = next_epoch;

        proof {
            let new_len: nat = self.entries@.len();
            assert(new_len == (len as nat) + 1);
            assert(Self::entry_inv_at(
                old(self).entries@[target_idx as int],
                target_idx as int,
                len as nat,
                old(self).current_epoch,
            ));

            assert forall|i: int| #![trigger self.entries@[i]]
                0 <= i < self.entries@.len() implies Self::entry_inv_at(
                    self.entries@[i],
                    i,
                    new_len,
                    self.current_epoch,
                ) by
            {
                if i < (len as int) {
                    assert(Self::entry_inv_at(
                        old(self).entries@[i],
                        i,
                        len as nat,
                        old(self).current_epoch,
                    ));
                }
            };

            assert forall|i: int, j: int|
                #![trigger self.entries@[i], self.entries@[j]]
                0 <= i < j < self.entries@.len()
                    && self.entries@[i].subject_slot == self.entries@[j].subject_slot
                implies !(self.entries@[i].status.is_active_spec()
                    && self.entries@[j].status.is_active_spec()) by
            {
                if j < (len as int) {
                    assert(self.entries@[i].subject_slot == old(self).entries@[i].subject_slot);
                    assert(self.entries@[j].subject_slot == old(self).entries@[j].subject_slot);
                    if self.entries@[i].status.is_active_spec() {
                        assert(old(self).entries@[i].status.is_active_spec());
                    }
                    if self.entries@[j].status.is_active_spec() {
                        assert(old(self).entries@[j].status.is_active_spec());
                    }
                } else {
                    assert(j == (len as int));
                    assert(self.entries@[j].subject_slot == subject_slot);
                    assert(self.entries@[i].subject_slot == old(self).entries@[i].subject_slot);
                    if i == (target_idx as int) {
                        assert(!self.entries@[i].status.is_active_spec());
                    } else if old(self).entries@[i].status.is_active_spec() {
                        assert(!self.entries@[i].status.is_active_spec());
                    }
                }
            };
        }

        Ok(new_id)
    }

    /// Explicitly retract an `Active` belief `target_id` without asserting a replacement claim.
    pub fn retract_belief(
        &mut self,
        target_id: BeliefId,
    ) -> (res: Result<BeliefEpoch, MnemopiKernelError>)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            res.is_err() ==> *final(self) == *old(self),
            (1 <= (target_id.0 as int) <= old(self).entries@.len()
                && old(self).entries@[(target_id.0 - 1) as int].status.is_active_spec()
                && old(self).current_epoch.0 < u64::MAX) ==> res.is_ok(),
            res.is_ok() ==> {
                let next_epoch = res.unwrap();
                let target_idx = (target_id.0 - 1) as int;
                &&& 1 <= (target_id.0 as int) <= old(self).entries@.len()
                &&& old(self).entries@[target_idx].status.is_active_spec()
                &&& next_epoch.0 == old(self).current_epoch.0 + 1
                &&& final(self).current_epoch == next_epoch
                &&& final(self).entries@.len() == old(self).entries@.len()
                &&& final(self).entries@[target_idx] == (BeliefEntry {
                    status: BeliefStatus::Retracted { at_epoch: next_epoch },
                    updated_epoch: next_epoch,
                    ..old(self).entries@[target_idx]
                })
                &&& (forall|i: int| #![trigger final(self).entries@[i]]
                    0 <= i < final(self).entries@.len() && i != target_idx
                        ==> final(self).entries@[i] == old(self).entries@[i])
            },
    {
        let len: usize = self.entries.len();
        if target_id.0 == 0 || (target_id.0 as u128) > (len as u128) {
            return Err(MnemopiKernelError::BeliefNotFound);
        }
        let target_idx: usize = (target_id.0 - 1) as usize;
        if !self.entries[target_idx].status.is_active() {
            return Err(MnemopiKernelError::BeliefNotActive);
        }
        if self.current_epoch.0 == u64::MAX {
            return Err(MnemopiKernelError::CounterOverflow);
        }

        let next_epoch = BeliefEpoch(self.current_epoch.0 + 1);
        let e = self.entries[target_idx];
        let updated = BeliefEntry {
            id: e.id,
            subject_slot: e.subject_slot,
            created_epoch: e.created_epoch,
            updated_epoch: next_epoch,
            status: BeliefStatus::Retracted { at_epoch: next_epoch },
            confidence_bp: e.confidence_bp,
        };
        self.entries.set(target_idx, updated);
        self.current_epoch = next_epoch;

        proof {
            assert forall|i: int| #![trigger self.entries@[i]]
                0 <= i < self.entries@.len() implies Self::entry_inv_at(
                    self.entries@[i],
                    i,
                    self.entries@.len(),
                    self.current_epoch,
                ) by
            {
                assert(Self::entry_inv_at(
                    old(self).entries@[i],
                    i,
                    old(self).entries@.len(),
                    old(self).current_epoch,
                ));
            };

            assert forall|i: int, j: int|
                #![trigger self.entries@[i], self.entries@[j]]
                0 <= i < j < self.entries@.len()
                    && self.entries@[i].subject_slot == self.entries@[j].subject_slot
                implies !(self.entries@[i].status.is_active_spec()
                    && self.entries@[j].status.is_active_spec()) by
            {
                assert(self.entries@[i].subject_slot == old(self).entries@[i].subject_slot);
                assert(self.entries@[j].subject_slot == old(self).entries@[j].subject_slot);
                if self.entries@[i].status.is_active_spec() {
                    assert(old(self).entries@[i].status.is_active_spec());
                }
                if self.entries@[j].status.is_active_spec() {
                    assert(old(self).entries@[j].status.is_active_spec());
                }
            };
        }

        Ok(next_epoch)
    }

    /// Filter the ledger down to recallable [`BeliefId`]s, proving **Contradiction, Supersession &
    /// Retraction Recall Suppression**:
    /// - Every returned `BeliefId` is in-bounds and currently `BeliefStatus::Active`
    ///   (zero `Contradicted`, `Superseded`, or `Retracted` beliefs ever leak into recall).
    /// - Every `Active` belief in the ledger is returned in strictly increasing ID order.
    /// - No two returned `BeliefId`s contend on the same `SubjectSlotHash`.
    pub fn filter_recallable_belief_ids(&self) -> (res: Vec<BeliefId>)
        requires
            self.inv(),
        ensures
            forall|p: int| #![trigger res@[p]]
                0 <= p < res@.len() ==> {
                    let id = res@[p];
                    &&& 1 <= (id.0 as int) <= self.entries@.len()
                    &&& self.entries@[(id.0 - 1) as int].id == id
                    &&& self.entries@[(id.0 - 1) as int].status == BeliefStatus::Active
                    &&& !self.entries@[(id.0 - 1) as int].status.is_suppressed_spec()
                },
            forall|i: int| #![trigger self.entries@[i]]
                0 <= i < self.entries@.len() && self.entries@[i].status.is_active_spec()
                    ==> res@.contains(self.entries@[i].id),
            forall|p: int, q: int| #![trigger res@[p], res@[q]]
                0 <= p < q < res@.len() ==> (
                    res@[p].0 < res@[q].0
                    && self.entries@[(res@[p].0 - 1) as int].subject_slot
                        != self.entries@[(res@[q].0 - 1) as int].subject_slot
                ),
    {
        let len: usize = self.entries.len();
        let mut out: Vec<BeliefId> = Vec::new();
        let mut idx: usize = 0;

        while idx < len
            invariant
                self.inv(),
                len == self.entries@.len(),
                0 <= idx <= len,
                forall|p: int| #![trigger out@[p]]
                    0 <= p < out@.len() ==> {
                        let id = out@[p];
                        &&& 1 <= (id.0 as int) <= (idx as int)
                        &&& self.entries@[(id.0 - 1) as int].id == id
                        &&& self.entries@[(id.0 - 1) as int].status == BeliefStatus::Active
                    },
                forall|k: int| #![trigger self.entries@[k]]
                    0 <= k < (idx as int) && self.entries@[k].status.is_active_spec()
                        ==> out@.contains(self.entries@[k].id),
                forall|p: int, q: int| #![trigger out@[p], out@[q]]
                    0 <= p < q < out@.len() ==> out@[p].0 < out@[q].0,
            decreases len - idx,
        {
            let e = self.entries[idx];
            proof {
                assert(Self::entry_inv_at(
                    self.entries@[idx as int],
                    idx as int,
                    self.entries@.len(),
                    self.current_epoch,
                ));
            }
            if e.status.is_active() {
                let ghost pre_out = out@;
                let ghost pushed_pos = out@.len() as int;
                out.push(e.id);
                proof {
                    assert(out@[pushed_pos] == e.id);
                    assert(out@.contains(self.entries@[idx as int].id));
                    assert forall|k: int| #![trigger self.entries@[k]]
                        0 <= k < (idx as int) && self.entries@[k].status.is_active_spec()
                        implies out@.contains(self.entries@[k].id) by
                    {
                        assert(pre_out.contains(self.entries@[k].id));
                        let witness = choose|w: int| 0 <= w < pre_out.len() && pre_out[w] == self.entries@[k].id;
                        assert(out@[witness] == self.entries@[k].id);
                    };
                    assert forall|p: int, q: int| #![trigger out@[p], out@[q]]
                        0 <= p < q < out@.len() implies out@[p].0 < out@[q].0 by
                    {
                        if q < pushed_pos {
                            assert(out@[p] == pre_out[p]);
                            assert(out@[q] == pre_out[q]);
                        } else {
                            assert(q == pushed_pos);
                            assert(out@[p] == pre_out[p]);
                            assert((out@[p].0 as int) <= (idx as int));
                            assert((out@[q].0 as int) == (idx as int) + 1);
                        }
                    };
                }
            } else {
                proof {
                    assert(!self.entries@[idx as int].status.is_active_spec());
                }
            }
            idx = idx + 1;
        }

        proof {
            assert forall|p: int, q: int| #![trigger out@[p], out@[q]]
                0 <= p < q < out@.len() implies (
                    out@[p].0 < out@[q].0
                    && self.entries@[(out@[p].0 - 1) as int].subject_slot
                        != self.entries@[(out@[q].0 - 1) as int].subject_slot
                ) by
            {
                assert(out@[p].0 < out@[q].0);
                let ip = (out@[p].0 - 1) as int;
                let iq = (out@[q].0 - 1) as int;
                assert(0 <= ip < iq < self.entries@.len());
                assert(self.entries@[ip].status.is_active_spec());
                assert(self.entries@[iq].status.is_active_spec());
                if self.entries@[ip].subject_slot == self.entries@[iq].subject_slot {
                    assert(!(self.entries@[ip].status.is_active_spec()
                        && self.entries@[iq].status.is_active_spec()));
                }
            };
        }

        out
    }
}

} // verus!
