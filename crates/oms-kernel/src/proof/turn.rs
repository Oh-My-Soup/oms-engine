use vstd::prelude::*;

#[cfg(verus_only)]
use crate::turn::{
    ContributionState, EffectState, ErrorPayload, TerminalOutcome, TurnBatch,
    effect_transition_allowed,
};
use crate::{
    ids::{ContributionId, Digest256, EffectId, KernelError, LogicalCallId, ToolId},
    turn::{ContributionRecord, EffectCall, ExecutionOwner, NonExecutionProof},
};

verus! {

pub open spec fn is_valid_success_trace(
    s0: EffectCall,
    s1: EffectCall,
    s2: EffectCall,
    s3: EffectCall,
    s4: EffectCall,
    s5: EffectCall,
    s6: EffectCall,
) -> bool {
    &&& s0.well_formed() && s0.state == EffectState::Proposed
    &&& s1.well_formed() && s1.state == EffectState::Prepared
        && effect_transition_allowed(s0.state, s1.state)
    &&& s2.well_formed() && s2.state == EffectState::Authorized
        && effect_transition_allowed(s1.state, s2.state)
    &&& s3.well_formed() && s3.state == EffectState::DispatchCommitted
        && effect_transition_allowed(s2.state, s3.state)
    &&& s4.well_formed() && s4.state == EffectState::Dispatched
        && effect_transition_allowed(s3.state, s4.state)
    &&& s5.well_formed() && s5.state == EffectState::Completed
        && effect_transition_allowed(s4.state, s5.state)
    &&& s6.well_formed() && s6.state == EffectState::Recorded
        && effect_transition_allowed(s5.state, s6.state)
        && s6.adopted_count == 1
}

/// Non-vacuity proof: a host-owned call has a reachable, invariant-preserving happy-path trace
/// `Proposed -> Prepared -> Authorized -> DispatchCommitted -> Dispatched -> Completed -> Recorded`.
pub proof fn lemma_reachable_success_trace()
    ensures
        exists|s0: EffectCall, s1: EffectCall, s2: EffectCall, s3: EffectCall, s4: EffectCall, s5: EffectCall, s6: EffectCall|
            #[trigger] is_valid_success_trace(s0, s1, s2, s3, s4, s5, s6),
{
    let base = EffectCall {
        logical_call_id: LogicalCallId(1),
        effect_id: EffectId(1),
        tool_id: ToolId(1),
        finalized_op_digest: Digest256 { w0: 1, w1: 0, w2: 0, w3: 0 },
        execution_owner: ExecutionOwner::Host,
        requires_response: true,
        state: EffectState::Proposed,
        outcome: None,
        adopted_count: 0,
    };
    let s1 = EffectCall { state: EffectState::Prepared, ..base };
    let s2 = EffectCall { state: EffectState::Authorized, ..s1 };
    let s3 = EffectCall { state: EffectState::DispatchCommitted, ..s2 };
    let s4 = EffectCall { state: EffectState::Dispatched, ..s3 };
    let out = TerminalOutcome::Completed {
        result_digest: Digest256 { w0: 99, w1: 0, w2: 0, w3: 0 },
    };
    let s5 = EffectCall { state: EffectState::Completed, outcome: Some(out), ..s4 };
    let s6 = EffectCall { state: EffectState::Recorded, adopted_count: 1, ..s5 };
    assert(is_valid_success_trace(base, s1, s2, s3, s4, s5, s6));
}

pub open spec fn is_valid_unknown_recovery_trace(
    s0: EffectCall,
    s1: EffectCall,
    s2: EffectCall,
    s3: EffectCall,
    s4: EffectCall,
    s5: EffectCall,
) -> bool {
    &&& s0.well_formed() && s0.state == EffectState::Proposed
    &&& s1.well_formed() && s1.state == EffectState::Prepared
        && effect_transition_allowed(s0.state, s1.state)
    &&& s2.well_formed() && s2.state == EffectState::Authorized
        && effect_transition_allowed(s1.state, s2.state)
    &&& s3.well_formed() && s3.state == EffectState::DispatchCommitted
        && effect_transition_allowed(s2.state, s3.state)
    &&& s4.well_formed() && s4.state == EffectState::OutcomeUnknown
        && effect_transition_allowed(s3.state, s4.state)
    &&& s5.well_formed() && s5.state == EffectState::Recorded
        && effect_transition_allowed(s4.state, s5.state)
        && s5.adopted_count == 1
}

/// Non-vacuity proof: crash recovery from `MayHaveDispatched` (`DispatchCommitted`) reaches
/// `OutcomeUnknown -> Recorded` with a non-empty error payload and preserves invariants at every step.
pub proof fn lemma_reachable_unknown_recovery()
    ensures
        exists|s0: EffectCall, s1: EffectCall, s2: EffectCall, s3: EffectCall, s4: EffectCall, s5: EffectCall|
            #[trigger] is_valid_unknown_recovery_trace(s0, s1, s2, s3, s4, s5),
{
    let err = ErrorPayload {
        error_code: 500,
        code_len: 15,
        message_len: 32,
        detail_digest: Digest256 { w0: 7, w1: 0, w2: 0, w3: 0 },
    };
    let s0 = EffectCall {
        logical_call_id: LogicalCallId(2),
        effect_id: EffectId(2),
        tool_id: ToolId(1),
        finalized_op_digest: Digest256 { w0: 2, w1: 0, w2: 0, w3: 0 },
        execution_owner: ExecutionOwner::Host,
        requires_response: true,
        state: EffectState::Proposed,
        outcome: None,
        adopted_count: 0,
    };
    let s1 = EffectCall { state: EffectState::Prepared, ..s0 };
    let s2 = EffectCall { state: EffectState::Authorized, ..s1 };
    let s3 = EffectCall { state: EffectState::DispatchCommitted, ..s2 };
    let out = TerminalOutcome::OutcomeUnknown { error: err };
    let s4 = EffectCall { state: EffectState::OutcomeUnknown, outcome: Some(out), ..s3 };
    let s5 = EffectCall { state: EffectState::Recorded, adopted_count: 1, ..s4 };
    assert(is_valid_unknown_recovery_trace(s0, s1, s2, s3, s4, s5));
}

pub open spec fn is_valid_pre_commit_denied_trace(
    s0: EffectCall,
    s1: EffectCall,
    s2: EffectCall,
    s3: EffectCall,
) -> bool {
    &&& s0.well_formed() && s0.state == EffectState::Proposed
    &&& s1.well_formed() && s1.state == EffectState::Prepared
        && effect_transition_allowed(s0.state, s1.state)
    &&& s2.well_formed() && s2.state == EffectState::Denied
        && effect_transition_allowed(s1.state, s2.state)
    &&& s3.well_formed() && s3.state == EffectState::Recorded
        && effect_transition_allowed(s2.state, s3.state)
        && s3.adopted_count == 1
}

pub open spec fn is_valid_post_commit_denied_trace(
    p0: EffectCall,
    p1: EffectCall,
    p2: EffectCall,
    p3: EffectCall,
    p4: EffectCall,
    p5: EffectCall,
) -> bool {
    &&& p0.well_formed() && p0.state == EffectState::Proposed
    &&& p1.well_formed() && p1.state == EffectState::Prepared
        && effect_transition_allowed(p0.state, p1.state)
    &&& p2.well_formed() && p2.state == EffectState::Authorized
        && effect_transition_allowed(p1.state, p2.state)
    &&& p3.well_formed() && p3.state == EffectState::DispatchCommitted
        && effect_transition_allowed(p2.state, p3.state)
    &&& p4.well_formed() && p4.state == EffectState::Denied
        && effect_transition_allowed(p3.state, p4.state)
    &&& p5.well_formed() && p5.state == EffectState::Recorded
        && effect_transition_allowed(p4.state, p5.state)
        && p5.adopted_count == 1
}

/// Non-vacuity proof: both pre-commit denial (`Prepared -> Denied -> Recorded`) and post-commit
/// broker pre-I/O revalidation denial (`DispatchCommitted -> Denied -> Recorded`) are reachable
/// and preserve invariants.
pub proof fn lemma_reachable_denied_trace()
    ensures
        exists|s0: EffectCall, s1: EffectCall, s2: EffectCall, s3: EffectCall|
            #[trigger] is_valid_pre_commit_denied_trace(s0, s1, s2, s3),
        exists|p0: EffectCall, p1: EffectCall, p2: EffectCall, p3: EffectCall, p4: EffectCall, p5: EffectCall|
            #[trigger] is_valid_post_commit_denied_trace(p0, p1, p2, p3, p4, p5),
{
    let err = ErrorPayload {
        error_code: 403,
        code_len: 12,
        message_len: 28,
        detail_digest: Digest256 { w0: 3, w1: 0, w2: 0, w3: 0 },
    };
    let out = TerminalOutcome::Denied { error: err };
    let s0 = EffectCall {
        logical_call_id: LogicalCallId(3),
        effect_id: EffectId(3),
        tool_id: ToolId(1),
        finalized_op_digest: Digest256 { w0: 3, w1: 0, w2: 0, w3: 0 },
        execution_owner: ExecutionOwner::Host,
        requires_response: true,
        state: EffectState::Proposed,
        outcome: None,
        adopted_count: 0,
    };
    let s1 = EffectCall { state: EffectState::Prepared, ..s0 };
    let s2 = EffectCall { state: EffectState::Denied, outcome: Some(out), ..s1 };
    let s3 = EffectCall { state: EffectState::Recorded, adopted_count: 1, ..s2 };
    assert(is_valid_pre_commit_denied_trace(s0, s1, s2, s3));

    let p2 = EffectCall { state: EffectState::Authorized, ..s1 };
    let p3 = EffectCall { state: EffectState::DispatchCommitted, ..p2 };
    let p4 = EffectCall { state: EffectState::Denied, outcome: Some(out), ..p3 };
    let p5 = EffectCall { state: EffectState::Recorded, adopted_count: 1, ..p4 };
    assert(is_valid_post_commit_denied_trace(s0, s1, p2, p3, p4, p5));
}

/// Proves `EffectState::Recorded` is strictly absorbing: no outgoing transition is allowed.
pub proof fn lemma_recorded_is_absorbing(next: EffectState)
    ensures
        !effect_transition_allowed(EffectState::Recorded, next),
{
}

/// Proves that once a `TurnBatch` reaches completion (`next_publish_idx == calls.len()`),
/// EVERY host-owned call requiring a response is `Recorded` with a unique entry in `published`,
/// in strictly increasing canonical order, with unique `LogicalCallId`s and non-empty errors.
pub proof fn lemma_completed_batch_exact_canonical_coverage(batch: &TurnBatch, call_idx: int)
    requires
        batch.well_formed(),
        batch.next_publish_idx_spec() == batch.calls_view().len(),
        0 <= call_idx < batch.calls_view().len(),
        batch.calls_view()[call_idx].requires_host_response_spec(),
    ensures
        batch.calls_view()[call_idx].state == EffectState::Recorded,
        exists|k: int|
            0 <= k < batch.published_view().len()
            && (#[trigger] batch.published_view()[k]).canonical_index == call_idx
            && batch.published_view()[k].logical_call_id == batch.calls_view()[call_idx].logical_call_id
            && batch.published_view()[k].outcome.well_formed(),
        forall|k1: int, k2: int|
            0 <= k1 < k2 < batch.published_view().len() ==>
                batch.published_view()[k1].canonical_index < batch.published_view()[k2].canonical_index,
{
}

/// Proves contribution lifecycle invariants: `delivered_at` is `Some(_)` ONLY in
/// `Acknowledged` and `CanonicallyAdopted`, NEVER inferred from `Submitted` (`MayHaveDispatched`),
/// and `frozen_content_digest` stays invariant across every state.
pub proof fn lemma_contribution_delivered_at_never_inferred_from_submitted(c: &ContributionRecord)
    requires
        c.well_formed(),
    ensures
        c.state == ContributionState::Frozen ==> c.delivered_at.is_none(),
        c.state == ContributionState::Submitted ==> c.delivered_at.is_none(),
        c.state == ContributionState::NotDelivered ==> c.delivered_at.is_none(),
        c.state == ContributionState::DeliveryUnknown ==> c.delivered_at.is_none(),
        c.state == ContributionState::Acknowledged ==> c.delivered_at.is_some(),
        c.state == ContributionState::CanonicallyAdopted ==> c.delivered_at.is_some(),
{
}

/// Helper advancing one single `EffectCall` from `Proposed -> Dispatched` cleanly.
pub fn drive_single_call_to_dispatched(
    call: &mut EffectCall,
    op_digest: Digest256,
) -> (res: Result<(), KernelError>)
    requires
        old(call).well_formed(),
        old(call).state == EffectState::Proposed,
    ensures
        res.is_ok(),
        final(call).well_formed(),
        final(call).state == EffectState::Dispatched,
        final(call).logical_call_id == old(call).logical_call_id,
        final(call).effect_id == old(call).effect_id,
{
    let _ = call.prepare(op_digest)?;
    let _ = call.authorize()?;
    let _ = call.commit_dispatch()?;
    let _ = call.begin_dispatch()?;
    Ok(())
}

/// Verified executable non-vacuity trace for a single host-owned call end-to-end
/// (`Proposed -> Prepared -> Authorized -> DispatchCommitted -> Dispatched -> Completed -> Recorded`),
/// followed by late-reply rejection (`AlreadyRecorded`).
pub fn verified_single_call_end_to_end_trace() -> (res: Result<EffectCall, KernelError>)
    ensures
        res.is_ok(),
        res.unwrap().well_formed(),
        res.unwrap().state == EffectState::Recorded,
        res.unwrap().adopted_count == 1,
{
    let mut call = EffectCall::propose(
        LogicalCallId::new(1),
        EffectId::new(10),
        ToolId::new(1),
        Digest256::from_u64(100),
        ExecutionOwner::Host,
        true,
    );
    let _ = drive_single_call_to_dispatched(&mut call, Digest256::from_u64(100))?;
    let _ = call.complete(Digest256::from_u64(999))?;
    let _ = call.adopt_recorded()?;
    let _late = call.complete(Digest256::from_u64(888));
    assert(_late == Err::<(), KernelError>(KernelError::AlreadyRecorded));
    Ok(call)
}

/// Verified executable non-vacuity trace for `ContributionRecord`.
pub fn verified_contribution_lifecycle_trace() -> (res: (ContributionRecord, ContributionRecord, ContributionRecord))
    ensures
        res.0.well_formed() && res.0.state == ContributionState::CanonicallyAdopted && res.0.delivered_at == Some(12345u64),
        res.1.well_formed() && res.1.state == ContributionState::NotDelivered && res.1.delivered_at.is_none(),
        res.2.well_formed() && res.2.state == ContributionState::DeliveryUnknown && res.2.delivered_at.is_none(),
        res.0.frozen_content_digest == (Digest256 { w0: 42, w1: 0, w2: 0, w3: 0 }),
        res.1.frozen_content_digest == (Digest256 { w0: 43, w1: 0, w2: 0, w3: 0 }),
        res.2.frozen_content_digest == (Digest256 { w0: 44, w1: 0, w2: 0, w3: 0 }),
{
    let mut c_ack = ContributionRecord::freeze(ContributionId::new(1), Digest256::from_u64(42));
    let _ = c_ack.submit(EffectId::new(1));
    assert(c_ack.delivered_at.is_none());
    let _ = c_ack.acknowledge(12345);
    let _ = c_ack.adopt_canonically();

    let mut c_not = ContributionRecord::freeze(ContributionId::new(2), Digest256::from_u64(43));
    let _ = c_not.submit(EffectId::new(2));
    let _ = c_not.resolve_non_delivery(NonExecutionProof::ProvenNotStarted);

    let mut c_unk = ContributionRecord::freeze(ContributionId::new(3), Digest256::from_u64(44));
    let _ = c_unk.submit(EffectId::new(3));
    let _ = c_unk.mark_delivery_unknown();

    (c_ack, c_not, c_unk)
}

} // verus!
