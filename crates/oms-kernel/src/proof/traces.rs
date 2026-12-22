//! Verified end-to-end success traces that span several calls or entries.

use vstd::prelude::*;

use crate::{
    ids::{
        BatchId, BranchId, Digest256, EffectId, KernelError, LeaseEpoch, LogicalCallIdAllocator,
        Revision, ToolId, TurnId, WriterId,
    },
    session::{
        CompactionPlan, EntryKind, FencedWriteGuard, LeaseState, MoveState, SessionArena,
        plan_compaction,
    },
    turn::{CallProposal, ExecutionOwner, NativeCorrelationPolicy, TurnBatch},
};
#[cfg(verus_only)]
use crate::{
    proof::session::lemma_compaction_succeeds_when_a_cut_fits,
    session::{
        ArenaEntry, branch_chain_valid_spec, branch_link_valid, compaction_cut_feasible,
        retained_entries_cost_prefix, total_retained_cost_spec,
    },
    turn::{
        EffectState, TerminalOutcome, count_host_responses_prefix, host_calls_ended_from_spec,
        is_adoptable_state, native_correlation_valid_spec, only_call_changed_spec,
    },
};

verus! {

/// Advances call `idx` of a batch from `Proposed` to `Dispatched` and leaves the other calls alone.
pub fn drive_batch_call_to_dispatched(
    batch: &mut TurnBatch,
    idx: usize,
    op_digest: Digest256,
) -> (res: Result<(), KernelError>)
    requires
        old(batch).well_formed(),
        idx < old(batch).calls_view().len(),
        old(batch).calls_view()[idx as int].state == EffectState::Proposed,
    ensures
        res.is_ok(),
        final(batch).well_formed(),
        final(batch).published_view() == old(batch).published_view(),
        final(batch).next_publish_idx_spec() == old(batch).next_publish_idx_spec(),
        final(batch).calls_view()[idx as int].state == EffectState::Dispatched,
        only_call_changed_spec(old(batch).calls_view(), final(batch).calls_view(), idx as int),
{
    let _ = batch.prepare_call(idx, op_digest)?;
    let _ = batch.authorize_call(idx)?;
    let _ = batch.commit_dispatch_call(idx)?;
    let _ = batch.begin_dispatch_call(idx)?;
    Ok(())
}

/// Verified trace of a two-call batch that finishes in reverse order. The second call is held back
/// until the first one ends, and both outcomes are then published in canonical order.
pub fn verified_batch_reverse_order_trace() -> (res: Result<TurnBatch, KernelError>)
    ensures
        res.is_ok(),
        res.unwrap().well_formed(),
        res.unwrap().next_publish_idx_spec() == 2,
        res.unwrap().published_view().len() == 2,
        res.unwrap().published_view()[0].canonical_index == 0,
        res.unwrap().published_view()[1].canonical_index == 1,
        res.unwrap().published_view()[0].outcome == (TerminalOutcome::Completed {
            result_digest: Digest256 { w0: 100, w1: 0, w2: 0, w3: 0 },
        }),
        res.unwrap().published_view()[1].outcome == (TerminalOutcome::Completed {
            result_digest: Digest256 { w0: 200, w1: 0, w2: 0, w3: 0 },
        }),
{
    let mut ids = LogicalCallIdAllocator::starting_at_one();
    let mut proposals: Vec<CallProposal> = Vec::new();
    proposals.push(CallProposal {
        effect_id: EffectId::new(1),
        tool_id: ToolId::new(1),
        op_digest: Digest256::from_u64(10),
        execution_owner: ExecutionOwner::Host,
        requires_response: true,
        native_call_id: Some(1),
    });
    proposals.push(CallProposal {
        effect_id: EffectId::new(2),
        tool_id: ToolId::new(2),
        op_digest: Digest256::from_u64(20),
        execution_owner: ExecutionOwner::Host,
        requires_response: true,
        native_call_id: Some(2),
    });
    proof {
        assert(proposals@.len() == 2);
        assert(proposals@[0].native_call_id == Some(1u64));
        assert(proposals@[1].native_call_id == Some(2u64));
        assert(native_correlation_valid_spec(proposals@));
    }
    let mut batch = TurnBatch::propose_batch(
        BatchId::new(1),
        TurnId::new(1),
        proposals.as_slice(),
        NativeCorrelationPolicy::RequireUniqueNonEmpty,
        &mut ids,
    )?;
    proof {
        assert(batch.calls_view()[0].requires_host_response_spec());
        assert(batch.calls_view()[1].requires_host_response_spec());
    }
    let _ = drive_batch_call_to_dispatched(&mut batch, 0, Digest256::from_u64(10))?;
    let _ = drive_batch_call_to_dispatched(&mut batch, 1, Digest256::from_u64(20))?;
    proof {
        assert(batch.calls_view()[0].state == EffectState::Dispatched);
        assert(batch.calls_view()[0].requires_host_response_spec());
    }

    // The second call finishes first. Nothing may be published yet.
    let _ = batch.complete_call(1, Digest256::from_u64(200))?;
    proof {
        assert(batch.calls_view()[0].state == EffectState::Dispatched);
        assert(batch.calls_view()[0].requires_host_response_spec());
    }
    let _early = batch.flush_canonical_publications();
    proof {
        assert(batch.next_publish_idx_spec() == 0);
        assert(count_host_responses_prefix(batch.calls_view(), 0) == 0);
        assert(batch.published_view().len() == 0);
        assert(batch.calls_view()[0].state == EffectState::Dispatched);
        assert(batch.calls_view()[1].state == EffectState::Completed);
    }

    // The first call finishes. Both outcomes are published, first call first.
    let _ = batch.complete_call(0, Digest256::from_u64(100))?;
    proof {
        let calls = batch.calls_view();
        assert(calls.len() == 2);
        assert(calls[0].state == EffectState::Completed);
        assert(calls[1].state == EffectState::Completed);
        assert forall|i: int|
            0 <= i < calls.len() && (#[trigger] calls[i]).requires_host_response_spec()
            implies is_adoptable_state(calls[i].state) by {
            assert(i == 0 || i == 1);
        };
        assert(host_calls_ended_from_spec(calls, 0));
    }
    let _rest = batch.flush_canonical_publications();
    proof {
        let calls = batch.calls_view();
        let published = batch.published_view();
        assert(batch.next_publish_idx_spec() == 2);
        assert(calls[0].requires_host_response_spec());
        assert(calls[1].requires_host_response_spec());
        reveal_with_fuel(count_host_responses_prefix, 3);
        assert(count_host_responses_prefix(calls, 2) == 2);
        assert(published.len() == 2);
        assert(published[0].canonical_index < published[1].canonical_index);
        assert(published[1].canonical_index < 2);
        assert(calls[published[0].canonical_index as int].outcome == Some(published[0].outcome));
        assert(calls[published[1].canonical_index as int].outcome == Some(published[1].outcome));
    }
    Ok(batch)
}

/// The three-entry branch of the compaction trace: only a cut before the last entry fits 80% of 100.
proof fn lemma_example_branch_fits(entries: Seq<ArenaEntry>)
    requires
        entries.len() == 3,
        entries[0].parent.is_none(),
        entries[0].token_cost == 20,
        entries[0].protected,
        entries[0].exchange_group_id == 0,
        entries[1].parent == Some(0usize),
        entries[1].token_cost == 60,
        !entries[1].protected,
        entries[1].exchange_group_id == 10,
        entries[2].parent == Some(1usize),
        entries[2].token_cost == 30,
        !entries[2].protected,
        entries[2].exchange_group_id == 20,
    ensures
        branch_chain_valid_spec(entries, seq![0usize, 1usize, 2usize], 2),
        !compaction_cut_feasible(entries, seq![0usize, 1usize, 2usize], 0, 10, 100),
        !compaction_cut_feasible(entries, seq![0usize, 1usize, 2usize], 1, 10, 100),
        compaction_cut_feasible(entries, seq![0usize, 1usize, 2usize], 2, 10, 100),
        total_retained_cost_spec(entries, seq![0usize, 1usize, 2usize], 2, 10) == 60,
{
    let branch = seq![0usize, 1usize, 2usize];
    assert(branch.len() == 3);
    assert(branch[0] == 0);
    assert(branch[1] == 1);
    assert(branch[2] == 2);
    assert(branch_link_valid(entries, branch, 0));
    assert(branch_link_valid(entries, branch, 1));
    assert forall|k: int| 0 <= k < branch.len() - 1 implies #[trigger] branch_link_valid(entries, branch, k) by {
        assert(k == 0 || k == 1);
    };
    reveal_with_fuel(retained_entries_cost_prefix, 4);
    assert(retained_entries_cost_prefix(entries, branch, 0, 3) == 110);
    assert(retained_entries_cost_prefix(entries, branch, 1, 3) == 110);
    assert(retained_entries_cost_prefix(entries, branch, 2, 3) == 50);
}

/// Verified trace of a compaction that succeeds: a protected root (20), a user turn (60) and a
/// reply (30) exceed 80% of a limit of 100. The plan drops the user turn and costs 60 with a
/// summary of 10.
pub fn verified_compaction_success_trace() -> (res: Result<CompactionPlan, KernelError>)
    ensures
        res.is_ok(),
        res.unwrap().cut_idx == 2,
        res.unwrap().retained_cost == 60,
{
    let mut arena = SessionArena::new(Revision::new(0));
    let lease = LeaseState {
        holder: WriterId::new(1),
        epoch: LeaseEpoch::new(1),
        is_valid: true,
    };
    let branch = BranchId::new(1);

    let g0 = FencedWriteGuard {
        expected_rev: Revision::new(0),
        writer_id: WriterId::new(1),
        expected_epoch: LeaseEpoch::new(1),
    };
    let _idx0 = arena.append_fenced(
        None,
        branch,
        EntryKind::Root,
        Digest256::from_u64(1),
        20,
        0,
        true,
        &lease,
        MoveState::Active,
        &g0,
    )?;
    assert(_idx0 == 0);
    let ghost root = arena.entries_view()[0];

    let g1 = FencedWriteGuard {
        expected_rev: Revision::new(1),
        writer_id: WriterId::new(1),
        expected_epoch: LeaseEpoch::new(1),
    };
    let _idx1 = arena.append_fenced(
        Some(0),
        branch,
        EntryKind::UserTurn,
        Digest256::from_u64(2),
        60,
        10,
        false,
        &lease,
        MoveState::Active,
        &g1,
    )?;
    assert(_idx1 == 1);
    let ghost user = arena.entries_view()[1];
    assert(arena.entries_view()[0] == root);

    let g2 = FencedWriteGuard {
        expected_rev: Revision::new(2),
        writer_id: WriterId::new(1),
        expected_epoch: LeaseEpoch::new(1),
    };
    let _idx2 = arena.append_fenced(
        Some(1),
        branch,
        EntryKind::AssistantTurn,
        Digest256::from_u64(3),
        30,
        20,
        false,
        &lease,
        MoveState::Active,
        &g2,
    )?;
    assert(_idx2 == 2);
    assert(arena.entries_view()[0] == root);
    assert(arena.entries_view()[1] == user);

    let plan = plan_compaction(&arena, 2, Revision::new(3), 100, 10);
    proof {
        let entries = arena.entries_view();
        let path = seq![0usize, 1usize, 2usize];
        lemma_example_branch_fits(entries);
        lemma_compaction_succeeds_when_a_cut_fits(entries, path, 2, 10, 100, 2, plan);
        let cut = plan.unwrap().cut_idx as int;
        assert(compaction_cut_feasible(entries, path, cut, 10, 100));
        assert(cut != 0);
        assert(cut != 1);
        assert(cut <= 2);
    }
    plan
}

} // verus!
