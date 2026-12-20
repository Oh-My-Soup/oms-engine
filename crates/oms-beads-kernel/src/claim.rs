use vstd::prelude::*;

use crate::types::{AgentId, BeadNode, BeadRev, BeadStatus, BeadsKernelError};

verus! {

/// Pure specification of when `claimer` may atomically claim `bead` under optimistic CAS
/// revision `expected_rev`.
pub open spec fn can_atomic_claim_spec(
    bead: BeadNode,
    claimer: AgentId,
    expected_rev: BeadRev,
) -> bool {
    bead.rev == expected_rev
        && bead.rev.0 < u64::MAX
        && bead.status != BeadStatus::Closed
        && (bead.assignee.is_none() || bead.assignee == Some(claimer))
}

/// Pure specification of when `caller` may release a claim on `bead` under optimistic CAS
/// revision `expected_rev`.
pub open spec fn can_release_claim_spec(
    bead: BeadNode,
    caller: AgentId,
    expected_rev: BeadRev,
) -> bool {
    bead.rev == expected_rev
        && bead.rev.0 < u64::MAX
        && bead.status != BeadStatus::Closed
        && bead.assignee == Some(caller)
}

/// Pure specification of when `bead` may be closed under optimistic CAS revision `expected_rev`.
pub open spec fn can_close_bead_spec(bead: BeadNode, expected_rev: BeadRev) -> bool {
    bead.rev == expected_rev && bead.rev.0 < u64::MAX
}

/// Pure specification of when `bead` may be reopened under optimistic CAS revision `expected_rev`.
pub open spec fn can_reopen_bead_spec(bead: BeadNode, expected_rev: BeadRev) -> bool {
    bead.rev == expected_rev
        && bead.rev.0 < u64::MAX
        && bead.status == BeadStatus::Closed
}

/// Verified optimistic CAS atomic claim reducer (`claim = true` contention control).
///
/// Proves **Optimistic CAS & Mutual Exclusion**:
/// - Succeeds (`Ok(next_rev)`) **iff** `bead.rev == expected_rev && bead.rev.0 < u64::MAX
///   && bead.status != Closed && (bead.assignee.is_none() || bead.assignee == Some(claimer))`.
/// - On success, transitions `bead.status = InProgress`, `bead.assignee = Some(claimer)`,
///   and `bead.rev.0 = expected_rev.0 + 1`, preserving `id`, `issue_type`, `priority`, and `parent_idx`.
/// - Any stale revision returns `Err(BeadsKernelError::RevisionMismatch)` leaving `bead` byte-identical.
/// - Any closed bead (with matching revision) returns `Err(BeadsKernelError::BeadClosed)` leaving `bead` byte-identical.
/// - Any foreign claimer `other != holder` (with matching revision on an unclosed bead) returns
///   `Err(BeadsKernelError::AlreadyClaimed { holder })` leaving `bead` byte-identical.
/// - At `u64::MAX` revision, fails closed with `Err(BeadsKernelError::CounterOverflow)` leaving `bead` byte-identical.
pub fn atomic_claim_bead(
    bead: &mut BeadNode,
    claimer: AgentId,
    expected_rev: BeadRev,
) -> (res: Result<BeadRev, BeadsKernelError>)
    ensures
        res.is_ok() <==> can_atomic_claim_spec(*old(bead), claimer, expected_rev),
        res.is_ok() ==> (
            res == Ok::<BeadRev, BeadsKernelError>(BeadRev((expected_rev.0 + 1) as u64))
            && final(bead).rev == res.unwrap()
            && final(bead).rev.0 == expected_rev.0 + 1
            && final(bead).rev.0 > old(bead).rev.0
            && final(bead).status == BeadStatus::InProgress
            && final(bead).assignee == Some(claimer)
            && final(bead).id == old(bead).id
            && final(bead).issue_type == old(bead).issue_type
            && final(bead).priority == old(bead).priority
            && final(bead).parent_idx == old(bead).parent_idx
            && (old(bead).inv() ==> final(bead).inv())
        ),
        res.is_err() ==> *final(bead) == *old(bead),
        old(bead).rev != expected_rev ==>
            res == Err::<BeadRev, BeadsKernelError>(BeadsKernelError::RevisionMismatch),
        (old(bead).rev == expected_rev && old(bead).status == BeadStatus::Closed) ==>
            res == Err::<BeadRev, BeadsKernelError>(BeadsKernelError::BeadClosed),
        (old(bead).rev == expected_rev
            && old(bead).status != BeadStatus::Closed
            && old(bead).assignee.is_some()
            && old(bead).assignee != Some(claimer)) ==> (
            res == Err::<BeadRev, BeadsKernelError>(BeadsKernelError::AlreadyClaimed {
                holder: old(bead).assignee.unwrap(),
            })
            && *final(bead) == *old(bead)
        ),
        (old(bead).rev == expected_rev
            && old(bead).rev.0 == u64::MAX
            && old(bead).status != BeadStatus::Closed
            && (old(bead).assignee.is_none() || old(bead).assignee == Some(claimer))) ==>
            res == Err::<BeadRev, BeadsKernelError>(BeadsKernelError::CounterOverflow),
{
    if bead.rev != expected_rev {
        return Err(BeadsKernelError::RevisionMismatch);
    }
    if bead.status == BeadStatus::Closed {
        return Err(BeadsKernelError::BeadClosed);
    }
    match bead.assignee {
        None => {}
        Some(holder) => {
            if holder != claimer {
                return Err(BeadsKernelError::AlreadyClaimed { holder });
            }
        }
    }
    let next_rev = match bead.rev.checked_next() {
        Ok(r) => r,
        Err(e) => return Err(e),
    };
    bead.status = BeadStatus::InProgress;
    bead.assignee = Some(claimer);
    bead.rev = next_rev;
    Ok(next_rev)
}

/// Verified optimistic CAS claim release reducer.
///
/// Only the current `assignee == Some(caller)` on a non-`Closed` bead with matching `expected_rev`
/// can release the bead back to `BeadStatus::Open` with `assignee = None`, bumping `rev` by `+1`.
/// All rejections leave `bead` byte-identical.
pub fn release_claim(
    bead: &mut BeadNode,
    caller: AgentId,
    expected_rev: BeadRev,
) -> (res: Result<BeadRev, BeadsKernelError>)
    ensures
        res.is_ok() <==> can_release_claim_spec(*old(bead), caller, expected_rev),
        res.is_ok() ==> (
            res == Ok::<BeadRev, BeadsKernelError>(BeadRev((expected_rev.0 + 1) as u64))
            && final(bead).rev == res.unwrap()
            && final(bead).rev.0 == expected_rev.0 + 1
            && final(bead).rev.0 > old(bead).rev.0
            && final(bead).status == BeadStatus::Open
            && final(bead).assignee.is_none()
            && final(bead).id == old(bead).id
            && final(bead).issue_type == old(bead).issue_type
            && final(bead).priority == old(bead).priority
            && final(bead).parent_idx == old(bead).parent_idx
            && (old(bead).inv() ==> final(bead).inv())
        ),
        res.is_err() ==> *final(bead) == *old(bead),
        old(bead).rev != expected_rev ==>
            res == Err::<BeadRev, BeadsKernelError>(BeadsKernelError::RevisionMismatch),
        (old(bead).rev == expected_rev && old(bead).status == BeadStatus::Closed) ==>
            res == Err::<BeadRev, BeadsKernelError>(BeadsKernelError::BeadClosed),
        (old(bead).rev == expected_rev
            && old(bead).status != BeadStatus::Closed
            && old(bead).assignee != Some(caller)) ==>
            res == Err::<BeadRev, BeadsKernelError>(BeadsKernelError::NotClaimHolder),
        (old(bead).rev == expected_rev
            && old(bead).rev.0 == u64::MAX
            && old(bead).status != BeadStatus::Closed
            && old(bead).assignee == Some(caller)) ==>
            res == Err::<BeadRev, BeadsKernelError>(BeadsKernelError::CounterOverflow),
{
    if bead.rev != expected_rev {
        return Err(BeadsKernelError::RevisionMismatch);
    }
    if bead.status == BeadStatus::Closed {
        return Err(BeadsKernelError::BeadClosed);
    }
    match bead.assignee {
        Some(holder) => {
            if holder != caller {
                return Err(BeadsKernelError::NotClaimHolder);
            }
        }
        None => {
            return Err(BeadsKernelError::NotClaimHolder);
        }
    }
    let next_rev = match bead.rev.checked_next() {
        Ok(r) => r,
        Err(e) => return Err(e),
    };
    bead.status = BeadStatus::Open;
    bead.assignee = None;
    bead.rev = next_rev;
    Ok(next_rev)
}

/// Verified optimistic CAS issue close reducer.
///
/// Strictly clears `assignee = None`, sets `status = BeadStatus::Closed`, and monotonically bumps
/// `rev` by `+1`. Fails closed on revision mismatch or `u64::MAX` overflow leaving `bead` identical.
pub fn close_bead(
    bead: &mut BeadNode,
    expected_rev: BeadRev,
) -> (res: Result<BeadRev, BeadsKernelError>)
    ensures
        res.is_ok() <==> can_close_bead_spec(*old(bead), expected_rev),
        res.is_ok() ==> (
            res == Ok::<BeadRev, BeadsKernelError>(BeadRev((expected_rev.0 + 1) as u64))
            && final(bead).rev == res.unwrap()
            && final(bead).rev.0 == expected_rev.0 + 1
            && final(bead).rev.0 > old(bead).rev.0
            && final(bead).status == BeadStatus::Closed
            && final(bead).assignee.is_none()
            && final(bead).id == old(bead).id
            && final(bead).issue_type == old(bead).issue_type
            && final(bead).priority == old(bead).priority
            && final(bead).parent_idx == old(bead).parent_idx
            && (old(bead).inv() ==> final(bead).inv())
        ),
        res.is_err() ==> *final(bead) == *old(bead),
        old(bead).rev != expected_rev ==>
            res == Err::<BeadRev, BeadsKernelError>(BeadsKernelError::RevisionMismatch),
        (old(bead).rev == expected_rev && old(bead).rev.0 == u64::MAX) ==>
            res == Err::<BeadRev, BeadsKernelError>(BeadsKernelError::CounterOverflow),
{
    if bead.rev != expected_rev {
        return Err(BeadsKernelError::RevisionMismatch);
    }
    let next_rev = match bead.rev.checked_next() {
        Ok(r) => r,
        Err(e) => return Err(e),
    };
    bead.status = BeadStatus::Closed;
    bead.assignee = None;
    bead.rev = next_rev;
    Ok(next_rev)
}

/// Verified optimistic CAS issue reopen reducer (`Closed -> Open`).
///
/// Requires `bead.status == BeadStatus::Closed` and matching `expected_rev`, strictly clears
/// `assignee = None`, transitions to `BeadStatus::Open`, and monotonically bumps `rev` by `+1`.
/// Fails closed on revision mismatch, non-closed status, or `u64::MAX` overflow leaving `bead` identical.
pub fn reopen_bead(
    bead: &mut BeadNode,
    expected_rev: BeadRev,
) -> (res: Result<BeadRev, BeadsKernelError>)
    ensures
        res.is_ok() <==> can_reopen_bead_spec(*old(bead), expected_rev),
        res.is_ok() ==> (
            res == Ok::<BeadRev, BeadsKernelError>(BeadRev((expected_rev.0 + 1) as u64))
            && final(bead).rev == res.unwrap()
            && final(bead).rev.0 == expected_rev.0 + 1
            && final(bead).rev.0 > old(bead).rev.0
            && final(bead).status == BeadStatus::Open
            && final(bead).assignee.is_none()
            && final(bead).id == old(bead).id
            && final(bead).issue_type == old(bead).issue_type
            && final(bead).priority == old(bead).priority
            && final(bead).parent_idx == old(bead).parent_idx
            && (old(bead).inv() ==> final(bead).inv())
        ),
        res.is_err() ==> *final(bead) == *old(bead),
        old(bead).rev != expected_rev ==>
            res == Err::<BeadRev, BeadsKernelError>(BeadsKernelError::RevisionMismatch),
        (old(bead).rev == expected_rev && old(bead).status != BeadStatus::Closed) ==>
            res == Err::<BeadRev, BeadsKernelError>(BeadsKernelError::BeadNotClosed),
        (old(bead).rev == expected_rev
            && old(bead).status == BeadStatus::Closed
            && old(bead).rev.0 == u64::MAX) ==>
            res == Err::<BeadRev, BeadsKernelError>(BeadsKernelError::CounterOverflow),
{
    if bead.rev != expected_rev {
        return Err(BeadsKernelError::RevisionMismatch);
    }
    if bead.status != BeadStatus::Closed {
        return Err(BeadsKernelError::BeadNotClosed);
    }
    let next_rev = match bead.rev.checked_next() {
        Ok(r) => r,
        Err(e) => return Err(e),
    };
    bead.status = BeadStatus::Open;
    bead.assignee = None;
    bead.rev = next_rev;
    Ok(next_rev)
}

} // verus!
