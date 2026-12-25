# Trusted computing base

This document lists what the eight verified OMS kernels prove, what those proofs assume, and what the runtime around them must do correctly. It is for anyone who changes a kernel, reviews a security boundary or needs to know which code has to be trusted.

Codes such as `R16` and `B5` are requirement IDs from [RFC-0001](docs/RFC-0001.md). Source comments cite them.

## Toolchain

The kernels are verified on Linux with these pinned versions, independent of the host toolchain.

| Component | Version |
| --- | --- |
| Rust compiler (`rust-toolchain.toml`) | `rustc 1.100.1` (`20ddd0171 2026-11-25`) |
| Verus (`verus` and `cargo-verus`) | `0.2026.12.13.c2ee748` |
| `vstd` proof library | `=0.0.0-2026-12-13-1030` |
| `z3` solver | `4.16.0` (manylinux) |

## Kernel inventory

All 1,329 items verify with 0 errors. `scripts/verify-kernels.sh` checks them and fails if a count differs from this table. CI runs it for every change to a kernel.

| Kernel | Verified items | Covers |
| --- | ---: | --- |
| `crates/oms-kernel` | 599 | Calls, queue, scheduling, permissions, session history, retries |
| `crates/oms-redaction-kernel` | 62 | Streaming secret redaction |
| `crates/oms-store-kernel` | 124 | TUF state, archive limits, grants and shadowing |
| `crates/oms-move-kernel` | 92 | Two-phase session moves |
| `crates/oms-board-kernel` | 136 | Shared board rules and bead dependencies |
| `crates/oms-beads-kernel` | 131 | Standalone task graph, claims, priorities and paging |
| `crates/oms-mnemopi-kernel` | 106 | Belief revision, reward scores and recall ranking |
| `crates/oms-compaction-kernel` | 79 | Context compaction, screen coordinates and ring indexes |
| Total | 1,329 | |

## Proof rules

`scripts/verify-kernels.sh` checks these rules in the source of each kernel:

- The crate root has `#![forbid(unsafe_code)]`, and there are no `unsafe` blocks.
- There is no `assume(...)`, `admit()`, `axiom` or `assume_specification`.
- There is no `#[verifier::external]` or `#[verus_verify(external)]`, and none of the `external_*` attributes: `external_body`, `external_fn_specification`, `external_type_specification` and `external_trait_specification`.
- There is no `cfg(not(verus_only))`.

Production builds (`cargo build`, `cargo test`) and verified builds (`cargo-verus verify`) run the same reducer code. `#[cfg(verus_only)]` is allowed only for ghost trait specifications, ghost spec re-exports and imports of ghost items.

### Ghost erasure

`Ghost<T>` fields exist only for the proofs. In a production build `Ghost<T>` is a zero-sized type. The tests named `ghost_state_is_erased_from_production_builds` check this for `CheckedIdCounter`, its typed allocators and both redactors, which must be exactly as large as their executable fields.

### `no_std`

The kernels are ordinary `std` crates and are not checked in a `no_std` build. They cannot be built as `no_std` without source changes:

- No crate root declares `#![no_std]`.
- All kernels except `oms-move-kernel` use `Vec` from the `std` prelude. They would need `extern crate alloc` and `use alloc::vec::Vec`.
- `vstd` is used with its default feature `std`. A `no_std` build needs `default-features = false` and the feature `alloc`.

From reading the source, nothing else stands in the way: the kernels use no other part of `std`, no I/O and no hash maps.

## oms-kernel

### ids

- The 14 typed IDs from RFC-0001 section 2.2, `Revision` and the supporting IDs use checked arithmetic that never wraps.
- `CheckedIdCounter` and the typed allocators return strictly increasing, pairwise distinct IDs and never reuse one.
- At `u64::MAX` they return `Err(KernelError::IdExhausted)`.
- Proof: `ids::lemma_allocated_ids_pairwise_distinct`.

### turn

- `EffectCall` (one call) and `TurnBatch` (many calls) enforce the transition graph in RFC-0001 section 2.2:

  ```text
  Proposed → Prepared → Authorized → DispatchCommitted
  DispatchCommitted → {Dispatched | Denied | Cancelled | OutcomeUnknown}
  Dispatched → {Completed | Failed | Cancelled | OutcomeUnknown} → Recorded
  ```

- `Failed`, `Denied` and `Cancelled` can also be reached before the dispatch commit.
- `Recorded` is final. A late reply returns `Err(AlreadyRecorded)` and never adds a second outcome.
- `CancelAck` without `NonExecutionProof::ProvenNotStarted` must move to `OutcomeUnknown`. This is proven for `EffectCall::resolve_cancel_ack` and for `TurnBatch::resolve_cancel_ack_call`, which the runtime uses for tool calls. The latter states the resulting state, outcome and return value for every input.
- `propose_batch` succeeds for valid input: correlation IDs that satisfy the policy, and enough unused `LogicalCallId` values. It fails with `MalformedNativeCorrelation` or `IdExhausted` otherwise.
- A transition on one call of a batch changes no other call, and keeps the identity and owner of the call.
- `flush_canonical_publications` covers every host-owned call that needs a response, in canonical call order `0..n`, even when calls finish in reverse. It skips provider-owned calls, and never passes a host-owned call that is still in flight. Once every host-owned call has ended, one flush publishes the whole batch.
- Every error outcome satisfies `code_len > 0 && message_len > 0`.
- In `ContributionRecord`, `delivered_at.is_some()` holds if and only if the state is `Acknowledged` or `CanonicallyAdopted`. It is never inferred from `Submitted` or `MayHaveDispatched`.
- `ContributionRecord` never changes `frozen_content_digest`.
- Proofs: `proof::turn::{lemma_reachable_success_trace, lemma_reachable_unknown_recovery, lemma_reachable_denied_trace, verified_single_call_end_to_end_trace, verified_contribution_lifecycle_trace}`, `proof::traces::verified_batch_reverse_order_trace`.

### queue

- `SteeringQueue` preserves item ownership through these states:

  ```text
  Queued → Claimed → Submitted → {Accepted | Rejected | Uncertain} → {Recorded | Restored}
  ```

- No item is lost or duplicated. `id` and `seq_no` strictly increase.
- At most one item in the queue is active at a time.
- `Uncertain` immediately invalidates the live steering continuation.
- Delivery order freezes while any item is deferred or restored (`FifoOrderFrozen`).
- Proofs: `proof::queue::{lemma_queue_zero_duplication, lemma_uncertain_invalidates_live_steering_continuation, verified_queue_happy_path_trace, verified_queue_uncertain_and_fifo_freeze_trace}`.

### schedule

- The O(1) frontier cursors in `FrontierScheduler` are equivalent (`<==>`) to the pairwise relation `effect_waits_for(later, earlier)`.
- Dependency paths strictly increase in index, so there are no cycles.
- Conditional progress (`B2`): unfinished work implies a witnessed operation that is `Running`, `Eligible` or `ExternalDependencyBlocked`.
- Proofs: `proof::schedule::{lemma_scheduling_barrier_matrix, lemma_scheduler_compact_refines_pairwise, lemma_scheduler_dag_acyclic, lemma_scheduler_b2_conditional_progress, verified_scheduler_trace}`.

### authority

- `CapabilitySet` (9 permissions, `resource_scope` and `secret_scope`) is a meet-semilattice under `intersect` and `subset_of`.
- `AuthorityLayers::effective` computes the greatest lower bound of six layers: `G_admin ∩ G_user ∩ G_module ∩ G_session ∩ G_parent ∩ G_invocation`.
- Admission is denied by default and requires `requested ⊆ G_effective`.
- Delegation never adds authority: `G_child ⊆ G_parent`. Strict attenuation (`⊂`) is also available.
- `ToolDeny` and `UserDeny` come before `RestrictedFolder`, even under `Yolo`.
- `RestrictedFolder` always produces `Prompt { cacheable: false, extension_answerable: false }`.
- `ApprovalBinding` has 10 fields and rejects untrusted channels (`FrontendExtension`).
- A mismatch in any `ApprovalBinding` field returns `Err(ApprovalInvalidated)`. This includes changed arguments (`finalized_op_digest`) and a stale `lease_epoch`.
- `project_public_event` returns exactly `project_public_event_spec`. A `PublicEvent` exposes a secret handle only when the viewer is authorized, and the value of an unauthorized handle does not influence the event.
- `PublicEvent` has no field for raw secret bytes. That is a property of the type, checked by review and not by a theorem.
- The runtime does not use this projection. It publishes `oms_contracts::EngineEvent`, which carries free text, so no kernel theorem covers it. Its safety rests on the redaction described under [Redaction](#redaction).
- Proofs: `proof::authority::{lemma_capability_intersect_is_glb, lemma_effective_authority_exact_six_layer_meet, lemma_default_deny_when_any_layer_empty, lemma_delegation_non_amplification_transitive, lemma_arg_mutation_invalidates_approval, lemma_stale_lease_epoch_invalidates_approval, lemma_resource_or_epoch_change_invalidates_approval, lemma_public_event_hides_unauthorized_handle, verified_policy_precedence_witness, verified_public_event_projection_witness}`.

### session

- `SessionArena` keeps `idx == i` and `parent < idx`, so the history has no cycles.
- `walk_branch_oldest_first` terminates because the index decreases.
- `check_fenced_cas` admits a mutation if and only if `observed_rev == expected_rev && lease.holder == writer_id && lease.epoch == expected_epoch && lease.is_valid && move_state.permits_mutation() && observed_rev < u64::MAX`.
- `plan_compaction` rejects stale source revisions and stays on the selected branch. A tip has exactly one branch.
- `retained_indices` is exactly the entries after the cut plus every `protected` entry before it, in branch order. All other branch entries are counted in `compacted_entry_count`.
- The cut never falls between two neighbours with the same non-zero `exchange_group_id`. Exchanges therefore stay whole if the entries of a group are adjacent on the branch and either all or none of them are `protected`. The kernel does not check these two conditions. See [Board, memory and compaction](#board-memory-and-compaction).
- `retained_cost` is the real sum of the retained entries, plus the summary if anything is cut. It meets the budget `5 * retained_cost <= 4 * context_limit` without overflow.
- `plan_compaction` returns a plan whenever a valid cut fits, and picks the first one. It returns `CompactionBudgetInfeasible` only when no valid cut fits.
- Proofs: `proof::session::{lemma_session_arena_acyclic, lemma_fenced_cas_rejects_any_violation, lemma_compaction_budget_monotone, lemma_branch_chain_unique, lemma_compaction_plan_retains_exactly, lemma_compaction_plan_keeps_exchanges_whole, lemma_compaction_succeeds_when_a_cut_fits, verified_session_arena_trace}`, `proof::traces::verified_compaction_success_trace`.

### retry

- `RetryController` works over a fixed, finite set of candidates.
- Every retry transition (`try_next_candidate`, `retry_current_with_budget`, `start_next_round_with_budget`) strictly decreases the lexicographic rank `(remaining_budget, remaining_unattempted_candidates)`.
- Resets therefore cannot loop forever, and retries always run out.
- Proofs: `proof::retry::{lemma_lex_lt_strict_order, lemma_lex_well_founded_no_infinite_descent, verified_retry_controller_trace}`.

## oms-redaction-kernel

### single

- `VerifiedLiteralRedactor` holds back at most `secret.len() - 1` bytes.
- Prefix safety: emitted bytes never need revision, whatever input follows. When the replacement is delimited for the pattern, no emitted prefix contains `secret`, even across 1-byte chunk splits.
- End-of-input equivalence: `emitted ++ finish() == spec_redact_whole(full_stream)`, byte for byte.
- Proofs: `proof::single::{lemma_streaming_emitted_prefix_safe_and_leak_free, lemma_streaming_bounded_delay, verified_split_secret_non_vacuity_witness}`.

### multi

- `VerifiedMultiLiteralRedactor` handles any finite set of `LiteralRule` values, including overlapping prefixes. It takes the leftmost, longest match.
- Emitted bytes never need revision, whatever input follows.
- End-of-input equivalence: `emitted ++ finish() == spec_redact_multi_whole(rules, full_stream)`, byte for byte.
- It holds back at most `max_pattern_len - 1` bytes.
- Proofs: `proof::multi::{lemma_multi_streaming_prefix_safe, lemma_multi_streaming_bounded_delay, verified_multi_overlap_split_witness}`.

## oms-store-kernel

### tuf

- `TufVerifierState` starts only from a valid root: `threshold >= 1`, `threshold <= key_ids.len()`, distinct keys and `now < expires_at`.
- Root rotation goes from `N` to `N+1` and needs a threshold of signatures from both the old and the new root.
- The high-water marks `(root, timestamp, snapshot, targets)` never go down, which blocks rollback.
- Snapshot and targets versions must match, which blocks mix-and-match attacks.
- Every role must be fresh (`now < expires_at`).
- `ActivatedTarget` is produced if and only if `computed_artifact_digest == targets.target_digest`.
- Proofs: `proof::tuf::{lemma_tuf_high_water_monotonic_transitive, lemma_tuf_active_target_has_complete_verified_chain, verified_tuf_attack_rejections_witness, verified_tuf_full_activation_trace_non_vacuity}`.

### archive

These hold for every tar entry admitted by `validate_relative_components` and `ArchiveBudget`:

- The path is relative and not empty. Depth is at most `MAX_DEPTH` and each component is at most `MAX_COMPONENT_LEN` long.
- No component is `.` or `..`, or contains `/`, `\` or NUL.
- No component is `.git`, `.oms` or `.oms-*` (ignoring ASCII case), or a name the caller reserved.
- No two paths collide after ASCII case folding, compared by `normalized_path_hash`.
- File count and decompressed bytes stay within checked budgets that cannot overflow.
- Proofs: `proof::archive::{lemma_valid_archive_path_lexical_containment, verified_archive_policy_non_vacuity_witness}`.

### shadowing

- `resolve_project_shadowing` admits a project module only when `ProjectModuleState::Enabled` holds, the candidate is trusted and a grant for the same context admits it.
- A project module that fails those checks never falls back to the user module.
- A disabled project module blocks the user module by default. If fallback is allowed, the user module must fit within the project's policy.
- `evaluate_grant_store_admission` admits a request if and only if a grant that is not revoked matches `(store_trust_root_id, publisher_id, module_id, artifact_digest, execution_context_id)` and the request's `policy_epoch`, and `requested_caps ⊆ granted_caps`.
- A grant is therefore never inherited by another project or another artifact digest.
- Proofs: `proof::shadowing::{lemma_cross_context_grant_never_admits, lemma_identity_or_epoch_mismatch_denies_grant, verified_shadowing_and_grants_non_vacuity_witness}`.

## oms-move-kernel

The theorems are in `proof::invariants`. The code is in the `types` and `protocol` modules.

### Theorem 1: no split brain

- `NodeMoveMode::permits_mutation` returns `true` if and only if the mode is `NodeMoveMode::Active`. It blocks `PreparingMove`, `MovedOut`, `Unallocated`, `PreparedInbound` and `AbortedInbound`.
- `Move2pcMachine::inv` holds after `init_move` (`Init ==> Inv`) and after every `MoveTransitionStep` (`Inv && Step ==> Inv`).
- The invariant gives `!(source.mode.permits_mutation_spec() && dest.mode.permits_mutation_spec())` and `!(source.lease_valid && dest.lease_valid)`.
- No pair of writes can pass `fenced_write_admitted_spec` on `source` and `dest` at the same time.
- Proofs: `proof::invariants::{theorem_1_inv_implies_mutual_exclusion, theorem_1_no_dual_fenced_writes, theorem_1_init_establishes_inv_and_mutual_exclusion, theorem_1_step_preserves_inv_and_mutual_exclusion}`.

### Theorem 2: no snapshot loss

This applies when `m.inv()` holds and `m.dest.mode == NodeMoveMode::Active`:

- The destination has the frozen revision and 256-bit digest: `dest.rev == expected_rev` and `dest.snapshot_digest == expected_digest`.
- The coordinator decision is `CoordinatorDecision::Commit`.
- The source cannot be changed: `!source.mode.permits_mutation_spec() && !source.lease_valid`.
- Proof: `proof::invariants::theorem_2_lossless_snapshot_preservation_on_commit`.

### Theorem 3: lease epochs only increase

- `LeaseEpoch::checked_next` never wraps. It returns `Err(CounterOverflow)` at `u64::MAX`.
- Each fresh `prepare_source`, `commit_dest` and `decide_and_abort` strictly increases the `LeaseEpoch` of the affected node.
- After `decide_and_abort` returns `source` to `Active`, a writer from before the move (`stale_epoch <= pre_abort_epoch`) is rejected with `MoveKernelError::StaleSourceFence`.
- Proofs: `proof::invariants::{verified_theorem_3_monotonic_fencing_prepare_source, verified_theorem_3_monotonic_fencing_commit_dest, verified_theorem_3_monotonic_fencing_decide_and_abort}`.

### Theorem 4: repeated steps change nothing

- There are 6 mutating transitions: `prepare_source`, `prepare_dest`, `decide_commit`, `commit_dest`, `finalize_source_moved_out` and `decide_and_abort`.
- Repeating one after `Ok` returns the same result and leaves the `Move2pcMachine` state unchanged (`mode`, `rev`, `snapshot_digest`, `lease_epoch`, `decision`).
- Proofs: `proof::invariants::{verified_theorem_4_idempotency_prepare_source, verified_theorem_4_idempotency_prepare_dest, verified_theorem_4_idempotency_decide_commit, verified_theorem_4_idempotency_commit_dest, verified_theorem_4_idempotency_finalize_source_moved_out, verified_theorem_4_idempotency_decide_and_abort}`.

### Theorem 5: the protocol can complete

- One trace runs a full move: `Active/Unallocated -> PreparingMove/PreparedInbound -> Commit -> MovedOut/Active`. It includes the refusal to abort (`CommitAlreadyDecided`) once `Commit` is recorded.
- A second trace aborts before the commit: `Abort -> Active/AbortedInbound`.
- Proofs: `proof::invariants::{verified_theorem_5_non_vacuity_complete_2pc_move, verified_theorem_5_non_vacuity_conservative_2pc_abort}`.

## oms-board-kernel

The theorems are in `proof::invariants`. The code is in the `clock`, `turf` and `beads_dag` modules.

### Governance steps and clock

- Every `BoardGovernanceStep` (`AcquireDibs`, `DropDibs`, `SetHalt`, `AdvanceClock`) preserves `BoardGovernanceState::inv()`.
- On `Err` the state does not change. On `Ok` the `WatermarkClock` advances by `+1`.
- `ClockOverflow` guards `u64::MAX`.
- `validate_rollup_provenance` (`ROLLUP`) requires `rollup_watermark <= current_clock` and at least one citation. Every cited item must exist and have a watermark no later than `rollup_watermark`.
- Proofs: `proof::invariants::{theorem_governance_step_preserves_inv_and_monotonic_clock, verified_trace_watermark_and_rollup_provenance}`.

### Theorem 1: halt and unhalt

- When `state.halted && !is_moderator`, `evaluate_may_write` returns `WriteGateDecision::BlockedByHalt` and never `Allowed`. This is the `HALT` rule.
- Only a moderator can `UNHALT`. `set_halt(false, false)` from anyone else fails with `BoardKernelError::ModeratorRequired` and keeps `state.halted == true`.
- Proofs: `proof::invariants::{theorem_halt_soundness_and_moderator_only_unhalt, verified_trace_halt_and_moderator_unhalt}`.

### Theorem 2: turf claims exclude others

- Under `state.inv()`, suppose agent `a` holds a live `DibsLease` (`DIBS`) on scope `s1` (`WholeBoard`, `FilePath` or `FileSymbol`).
- For every other non-moderator `b != a` and every overlapping scope `s2`, `evaluate_may_write` never returns `Allowed`. `acquire_dibs` fails and leaves the state unchanged.
- Overlap is `scopes_overlap_spec(s1, s2)`. It includes a `FilePath` and a `FileSymbol` inside it, and `WholeBoard`.
- Separate scopes, and scopes that were dropped or whose TTL expired, stay usable at the same time.
- Proofs: `proof::invariants::{theorem_dibs_hierarchical_mutual_exclusion, verified_trace_dibs_path_vs_symbol_overlap_and_ttl_expiry}`.

### Theorem 3: one owner per bead

- A successful `atomic_claim_bead(&mut bead, holder)` moves the `Beads` item to `InProgress`, owned by `Some(holder)`.
- A retry by the same `holder` changes nothing.
- Another claimer (`other != holder`) gets `Err(AlreadyClaimed { holder })`, and `bead` does not change.
- A closed bead returns `Err(BeadClosed)`.
- Proof: `proof::invariants::theorem_beads_atomic_claim_mutual_exclusion`.

### Theorem 4: bead dependencies have no cycles

- Topological ranks (`rank[blocker] < rank[child]`) rule out self-loops, 2-cycles and cycles of any length.
- `can_add_edge_bounded_acyclic` rejects any edge that closes a chain of up to `num_nodes` hops.
- `promote_blocker_priority` only raises urgency.
- `is_bead_ready` admits a bead if and only if it is open and all its blockers are closed.
- Proofs: `proof::invariants::{theorem_dag_acyclicity_and_bounded_cycle_completeness, verified_trace_beads_claim_ready_and_dag_cycle_rejection}`.

## oms-beads-kernel

The theorems are in `proof::invariants`. The code is in the `claim`, `dag` and `paging` modules.

### Graph invariant

- Every `BeadsGraphStep` (`AddBead`, `AddBlockingEdge`, `ClaimBead`, `ReleaseClaim`, `CloseBead`, `ReopenBead`) preserves `BeadsGraphState::inv()`. On `Err` the state does not change.
- The invariant covers priorities (`<= MAX_BEAD_PRIORITY`), strictly increasing `BeadId` values and valid parent indexes.
- It also covers edges: in bounds, no loops, no duplicates and no cycles.
- Proof: `proof::invariants::theorem_graph_step_preserves_inv`.

### Theorem 1: claims need the current revision

- `atomic_claim_bead`, `release_claim`, `close_bead` and `reopen_bead` compare against `expected_rev`.
- Each change increases `BeadRev`, with an overflow guard.
- Two agents cannot own the same bead (`AlreadyClaimed`), and only the active holder can release it.
- Proofs: `proof::invariants::{theorem_1_optimistic_cas_claim_mutual_exclusion, verified_trace_types_and_cas_lifecycle}`.

### Theorem 2: no cycles of any length

- `BeadsGraphState::inv()` implies that `has_cycle_at_spec` is false everywhere.
- `check_edge_would_create_cycle` and `is_reachable_exact` are sound and complete against graph reachability.
- Proofs: `proof::invariants::{theorem_2_graph_inv_implies_no_cycles_any_length, verified_trace_dag_cycles_partition_and_auto_promotion}`.

### Theorems 3 and 4: ready and blocked beads

- Every open bead is either ready (`bead_ready_spec`) or blocked (`bead_blocked_spec`), never both.
- Closing the last unclosed blocker of a blocked bead makes it ready and does not change unrelated beads.
- Proofs: `proof::invariants::{theorem_3_open_ready_blocked_exact_partition, theorem_4_blocker_close_auto_promotion}`.

### Theorems 5 and 6: priority inheritance and epics

- `compute_effective_priorities` gives each bead the most urgent priority among itself and the beads that depend on it, directly or not.
- Urgency never drops: `eff[i] <= beads[i].priority`. No value exceeds `MAX_BEAD_PRIORITY`.
- Each value comes from a real ancestor (`has_bead_priority_ancestor_spec`), so an all-zero answer is ruled out.
- `eff[v]` is the greatest lower bound of `{v} ∪ dependents*(v)`. It is also the largest valid assignment, so it changes as little as possible (`alt[v] <= eff[v]`).
- `epic_complete_spec` holds if and only if every child linked by `parent_idx` is closed.
- Proofs: `proof::invariants::{theorem_5_critical_path_priority_inheritance, theorem_6_epic_completion_rollup, verified_trace_priority_step_and_epic_rollup, verified_trace_effective_priority_exact_minimum}`.

### Theorem 7: paging stays in bounds

- `compute_page_bounds(total, offset, limit)` returns a slice `[start, end]` with `start <= end <= total` and `end - start <= limit`.
- It does not overflow, even near `usize::MAX`.
- The cursor moves forward whenever `offset < total && limit > 0`.
- Proofs: `proof::invariants::{theorem_7_paging_bounds_and_progress, verified_trace_paging_bounds}`.

## oms-mnemopi-kernel

The theorems are in `proof::invariants`. The code is in the `belief` and `reward` modules.

### Theorem 1: belief chains have no cycles

- `BeliefLedgerState::new` establishes `inv()`. Every `BeliefTransitionStep` (`AdvanceEpoch`, `AssertSuperseding`, `AssertContradicting`, `Retract`) preserves it.
- `current_epoch` never decreases, and `entries` is append-only. On `Err` the step fails closed.
- Every `Superseded` or `Contradicted` chain strictly increases `BeliefId`, so there are no cycles of any length.
- Proofs: `proof::invariants::{theorem_1_init_establishes_inv, theorem_1_step_preserves_inv_and_monotonicity, lemma_theorem_1_no_supersession_cycles}`.

### Theorem 2: one active belief per slot

- Under `ledger.inv()`, each `SubjectSlotHash` has at most one `BeliefStatus::Active` entry.
- `assert_superseding_belief` replaces the earlier active belief in one step, and `active_belief_for_slot(slot)` then returns the new one.
- Proofs: `proof::invariants::{lemma_theorem_2_at_most_one_active_per_slot, verified_theorem_2_supersession_replaces_prior_active}`.

### Theorem 3: recall returns only active beliefs

- `filter_recallable_belief_ids` returns an ID if and only if its status is `BeliefStatus::Active`.
- `Contradicted`, `Superseded` and `Retracted` beliefs are never returned.
- Proof: `proof::invariants::verified_theorem_3_recall_suppression_sound_and_complete`.

### Theorem 4: helpful feedback never lowers a score

- Recording helpful feedback (`helpful -> helpful + 1`) never lowers `smoothed_empirical_rate_bp` or `conservative_reward_score_bp`, and never raises `uncertainty_penalty_bp_spec`.
- Scores stay within `0..=SCORE_SCALE` (`10_000`), with overflow checks.
- Proofs: `proof::invariants::{lemma_theorem_4_helpful_feedback_monotonicity, verified_theorem_4_exec_helpful_monotonicity}`.

### Theorems 5 and 6: rank fusion over five voices

- A better (smaller) 1-based rank never lowers `rrf_term`: `1 <= r1 <= r2 ==> rrf(r1) >= rrf(r2)`.
- Appearing in one more recall voice, or ranking better in any voice, never lowers `fuse_five_voices`.
- One end-to-end trace covers supersession, contradiction, retraction, recall filtering, reward updates and 5-voice fusion.
- Proofs: `proof::invariants::{lemma_theorem_5_rrf_rank_monotonicity, verified_theorem_5_exec_rrf_rank_monotonicity, lemma_theorem_5_voice_inclusion_and_rank_dominance, verified_theorem_5_exec_voice_inclusion_monotonicity, verified_theorem_6_non_vacuity_mnemopi_end_to_end}`.

## oms-compaction-kernel

The theorems are in `proof::invariants`. The code is in the `shake` and `scalar` modules.

### Theorem 1: compaction does not retrigger itself

- When `5 * retained_tokens <= 4 * context_limit` (`fits_hysteresis_budget`, 80% of the limit), `should_trigger_shake(retained_tokens, context_limit)` is `false`.
- A stage chosen by `select_minimal_shake_stage` therefore never triggers another compaction straight away.
- Proofs: `proof::invariants::{lemma_theorem_1_hysteresis_non_oscillation, verified_theorem_1_compacted_stage_never_retriggers_shake}`.

### Theorem 2: the mildest stage that fits is chosen

- `ShakeCompaction` has 4 stages. For valid span items, each keeps no more tokens than the one before: `protected_tokens == Stage4 <= Stage3 <= Stage2 <= Stage1 <= Stage0`.
- Every milder stage than the one `select_minimal_shake_stage` picks exceeds the 80% budget. Every stronger stage keeps at most as many tokens.
- Proofs: `proof::invariants::{lemma_theorem_2_five_stage_cost_chain, verified_theorem_2_exec_monotonic_cost_chain, verified_theorem_2_minimal_stage_maximizes_retained_fidelity}`.

### Theorem 3: protected spans and tool exchanges stay whole

- Every item with `protected == true` keeps 100% of its `base_tokens` at every stage.
- `find_valid_middle_cut` never splits two items that share a non-zero `exchange_group_id`, whether adjacent or interleaved.
- Proofs: `proof::invariants::{lemma_theorem_3_protected_items_retain_100_pct, verified_theorem_3_atomic_cut_never_splits_exchange_group}`.

### Theorem 4: screen coordinates stay in bounds

- `fit_standard_capture_dimensions` maps any `(native_w >= 1, native_h >= 1)` into `[1..=1280] × [1..=896]` without overflow.
- `map_model_point_to_native` maps any `(model_x < cap_w, model_y < cap_h)` to a point with `nat_x < native_w && nat_y < native_h`.
- The mapping keeps order on both axes: `x1 <= x2 ==> nat_x1 <= nat_x2`.
- Proofs: `proof::invariants::{verified_theorem_4_standard_capture_and_point_in_bounds, verified_theorem_4_coordinate_monotonicity}`.

### Theorems 5 and 6: ring indexes are distinct

- `ring_slot_index` maps distinct logical indexes `idx1 != idx2 < len <= capacity` to distinct slots `< capacity`. It does not overflow, even near `usize::MAX`.
- One end-to-end trace covers 4-stage compaction, cut shifting, a 4K→1280×720 capture and `usize::MAX` wrap-around.
- Proofs: `proof::invariants::{verified_theorem_5_ring_slot_in_bounds_and_distinct, verified_theorem_6_non_vacuity_compaction_and_scalar_trace}`.

## Assumptions

The proofs are conditional (`R1`). They cover the executable reducers in the eight kernel crates. Everything in this section is outside Verus and has to be trusted or reviewed. See RFC-0001 sections 1, 3.2, 4.3, 4.4, 5 and 7.

### Toolchain and verifier

These are assumed correct: `rustc 1.100.1`, LLVM code generation, the VIR lowering in Verus `0.2026.12.13.c2ee748`, `vstd` and `z3 4.16.0`.

### Kernel bridge

`oms-runtime/src/kernel_bridge.rs` translates between the types of `oms-contracts` and the types of `oms-kernel`. It is not verified, so a theorem about a kernel value holds for the original value only if this translation is right. Review it like kernel code.

These mappings lose nothing: session, branch, turn, batch, effect and logical call IDs, the three epochs, scheduling classes, execution owners, effect states and delivery states. Content and artifact digests keep all 256 bits. `InvocationId` is the logical call ID.

These mappings lose information:

| Mapping | What is lost | What is assumed |
| --- | --- | --- |
| Tool name to `ToolId`, resource handle and path to `ResourceId` and `ResourceScope::Single`, provider call ID to native call ID | They become the first 64 bits of a SHA-256 hash with a prefix per kind. The value 0 becomes 1 | Two different values never get the same 64 bits |
| Provider call ID | Leading and trailing whitespace. An empty ID becomes `None` | IDs that differ only there are the same |
| `CapabilitySpec` to `CapabilitySet` | Limits that have no kernel field: file constraints and write size, network protocol and redirects, secret operation, `delegatable` and `max_depth` | The brokers and grant checks enforce them |
| A capability without a scope, such as `SessionRead` for any session or `ProcessSpawn` without programs | It maps to `ResourceScope::Empty`, which every scope contains | Admission checks only the permission flag. Limits on the resource are enforced elsewhere |
| `ProcessSpawn` with several programs | The whole list becomes one hash | For admission, a grant for several programs covers only the same list. The grant check in `oms-store` compares the programs one by one |
| `ProcessSpawn` with `allow_network` | It sets the network flag, without an origin | The sandbox of the process decides which connections are possible |
| Error code and message to `ErrorPayload` | The text. The kernel keeps its lengths and a digest | The digest identifies the text. An empty code or message is replaced or rejected before it reaches the kernel |

What a collision of 64-bit values would do:

- Two resources with the same ID look the same to the capability check, so a grant for one would admit the other. Someone who can choose both names needs about 2^32 attempts to find such a pair. Matching the ID of a given resource takes about 2^64.
- An approval for one call does not carry over to another call because of a collision. `ApprovalBinding` also holds the full 256-bit digest of the tool name and arguments.
- Two provider call IDs with the same value make `propose_batch` reject the batch. Nothing runs.

SHA-256 is assumed to be collision resistant, and `canonical_json_bytes` is assumed to give different bytes for different arguments.

`validate_json_schema` checks the arguments of a call before the kernel sees it. It knows only these keywords: `type` with one name, `enum`, `minLength`, `maxLength`, `minimum`, `maximum`, `required`, `properties`, `additionalProperties: false` and `items`. A tool must check everything else in its schema, such as `pattern`, `oneOf` or `$ref`, itself.

### Native process confinement

`ConfinedNative` modules rely on `oms-confinement` and `oms-platform-fs-safe` from `oms-platform`, and on these Linux features:

- Landlock ABI v1 or later. Below v6 (before Linux 6.12), the seccomp filter keeps signals inside the sandbox, and below v3 (before Linux 6.2) it denies truncation that Landlock would miss.
- `PR_SET_NO_NEW_PRIVS`.
- A seccomp-BPF filter. Among the blocked calls and flags are `pidfd_open`, `pidfd_getfd`, `pidfd_send_signal`, `open_by_handle_at`, `name_to_handle_at`, `kcmp`, `process_madvise`, `process_mrelease`, `setsid`, `setpgid` and `CLONE_NEWTIME`.
- The same filter denies changes of modes, owners, timestamps and extended attributes to a process without writable paths. A process with writable paths, such as a sandboxed shell command, can change them on every file that the user owns, because Landlock has no right for this.
- A filter on `arg0` of `prctl` that blocks `PR_SET_PDEATHSIG`, `PR_SET_DUMPABLE` and `PR_SET_PTRACER`.
- A filter on `arg0` of `prlimit64` that allows only pid 0, the calling process. A module cannot read or change the resource limits of another process.
- Process groups. `ConfinedChild` kills the whole group once, also if the leader was already reaped, so `kill_tree` and `Drop` also end orphaned grandchildren.
- File access relative to an open folder, one path component at a time and without following links: `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` on Linux, `openat(O_NOFOLLOW)` on macOS, `NtCreateFile` relative to the parent handle on Windows.

`ToolHost` in `oms-runtime` supervises each module process:

- A supervisor task kills the process group when the RPC connection closes for any reason, including a missed deadline or a bad frame. It also checks the grant of the module every second and kills the module when the grant was revoked, expired or was narrowed.
- A stopped module is never used again. Its tools leave the tool list, and loading it again starts a new process. A running process is used again only for the same sandbox and the same arguments.
- Each process gets a new `ConnectionEpoch`, taken from the clock and always increasing within one host process.
- The error output of a module is read all the time. The last 4 KiB are kept and added, after redaction, to the result of a call that lost its module.

### WebAssembly and RPC tools

`ConfinedComponent` modules run in `oms-wasm-host`. RPC tools connect through `oms-sdk`.

- These parts of Wasmtime `51.0` are assumed correct: Cranelift code generation, linear memory sandboxing, fuel accounting, `StoreLimits` and epoch interruption.
- Guests use the WIT world `oms:plugin@0.1.0/tool-plugin` in a new `wasmtime::Store` for each call (`B5`).
- Guests get no ambient WASI p2 authority: no preopened directories, environment, arguments, network or sockets, and clocks fixed at zero.
- A thread of its own advances the epoch. A guest that never yields is therefore interrupted even while all threads of the async runtime are busy.
- `WasmComponentHost` and `RpcToolClient` require an `AuthorizationBinding` owned by the host. A missing binding fails, and epochs sent by the guest are not trusted.
- Both check `granted_capabilities` before calling `ConfinedFsCapBroker`: `root_handle`, `subpath`, `allow_subdirectories`, `allowed_extensions` and `max_read_bytes`.
- `ConfinedFsCapBroker` checks the epochs and the root on the thread that does the file operation, directly before it. A revocation therefore also stops an operation that still waits for a thread.
- The capabilities of a call come from the tool descriptor, limited by the grant in `grants.sqlite`. A tool that asks for more than the grant stops the load. A module started without a grant gets no capability.
- Every host callback of a module with a grant reads the grant and both epochs from `grants.sqlite` again.
- Both replace `StaleEpoch` details with `"stale authorization epoch"`, so a guest cannot learn the live epochs.
- Both apply `max_output_bytes` to `Ok(response)` and `Err(message)`.

### Module stores

`oms-store` relies on SHA-256 collision and preimage resistance, and on Ed25519 signatures (`ed25519-dalek`) being unforgeable.

TUF stores:

- `oms store publish-tuf --key-in` keeps the entries of an existing `targets.json` only if the same key signed it. It copies an existing `1.root.json` to `--bootstrap-out` only if that key signed it, or if the same file is already there.
- `TufStateStore` saves rotated roots and the marks `(high_water_root, high_water_timestamp, high_water_snapshot, high_water_targets)` in `tuf_state.sqlite`. A restart therefore cannot roll back `TufVerifierState`. The marks are saved as soon as the whole chain verifies, before an artifact is downloaded, so a failed install or a `store grant` also counts.
- Expiry is checked against the system clock, which is trusted to be roughly right. A clock that runs slow accepts expired metadata, and one that runs fast refuses valid metadata. For each repository, `trusted_time_unix_secs` holds the latest time at which a chain was accepted, and no earlier time is used after that. Setting the clock back therefore does not make expired metadata valid again. On the first contact with a repository there is no such time.
- Only the newest root must not be expired. The pinned `1.root.json` and the roots after it are walked without an expiry check, but each step still needs the signatures of the old and the new root.
- That database uses SQLite WAL and mode `0o600`, and sits outside project directories.
- `TufRemoteClient` follows no redirects (`reqwest::redirect::Policy::none()`, `RedirectPolicy::DenyAll`), limits response size and rejects remote URLs that are not TUF (`R20`). Metadata must arrive within 15 seconds and an archive within 15 minutes. A download also ends when nothing arrives for 15 seconds.
- `validate_archive_with_kernel` first runs `oms_platform_fs_safe::inspect_tar_gz_entries_bounded`, which limits the gzip stream and caps PAX headers at 64 KiB. It then applies `oms_store_kernel::ArchiveBudget`.
- `inspect_tar_gz_entries_bounded` also rejects Windows device names such as `CON` and `NUL`. This check is outside the verified kernel.

Installs (`oms-store::installer`):

- The capabilities that a module's tools report must be covered by the grant, or by the signed manifest if there is no grant yet. A tool that states no byte limit gets the limit of the grant. `workspace-root` in a signed manifest and `workspace` in the host are the same root.
- A module whose manifest needs other schema, interface or protocol versions is refused at install and when it is loaded.
- A WebAssembly component is compiled and asked for its tools before it is published. It may be published for `wasm32-wasip2`.
- `manifests/` holds a receipt for each store that delivered an archive. The files of a generation must match the receipt for the store of the active module.
- `active/` decides which generation runs. If the process stops between the update of the pointer and of `oms.lock`, the copy in `pending/` proves it and the next check completes the lockfile. Any other mismatch is reported as tampering.
- Every install first removes staging directories that crashed installs left behind. `flock` locks keep it away from running installs, so the data directory must be on a filesystem that supports them.

Grants (`oms-store::grants`):

- The default data directories of `oms` and `oms-next` share `$XDG_DATA_HOME/oms/grants.sqlite`, or `~/.local/share/oms/grants.sqlite`. The old file of each program is imported once and left in place. A data directory chosen with `--data-dir` has its own `grants.sqlite`.
- The directories and databases that hold grants, modules and update state must belong to the current user and must not be writable by everyone.
- `store revoke` ends the grants of a module in one context and raises `capability_epoch`.

OCI v1.1 registries (`oms-store::oci`):

- `OciStoreClient` checks the raw manifest bytes against the pinned SHA-256 digest before parsing the JSON.
- For `VerifiedTufCatalog` anchors it checks the expiry of all 4 roles (`now_unix_secs < expires_at`) and the SHA-256 links `timestamp -> snapshot -> targets`.
- It applies `RedirectPolicy::DenyAll` and checks the Ed25519 `OciAttestationEnvelope` against `OciTrustRoot`.
- It checks extracted layers with `oms_store_kernel::ArchiveBudget`.

Legacy marketplace plugins (`oms-store::marketplace`):

- `import_legacy_marketplace_plugin` reads a folder with `oms-plugin.json`, `.oms-plugin/plugin.json`, `.claude-plugin/plugin.json` or a `package.json` with an `oms` object, or the index of a marketplace (`registry.json` or `marketplace.json`).
- The result is a data-only `QuarantinedMarketplacePackage`. Its `required_capabilities` are empty, except for one `ProcessSpawn` or `NetworkConnect` for each MCP server that the plugin declares.
- Dangerous environment overrides are blocked, including `LD_PRELOAD`, `NODE_OPTIONS`, `PYTHONPATH`, `HTTP_PROXY` and `SSL_CERT_FILE`. So are `..` segments in a path, also inside an argument such as `--mount=src=../x`.
- `NetworkConnect.origin` is normalized to `scheme://host:port`.
- A declared MCP server starts only after a `HostGrantStore` grant for that context. `subpath_covers` respects `allow_subdirectories`.

### Coordination daemon

`oms-daemon` relies on these checks:

- It listens only on a per-user Unix socket with mode `0o600`, in a `0o700` directory that is not a symlink.
- It checks `file_type().is_socket()` with `symlink_metadata` before removing a stale socket.
- It authenticates each connection with Linux `SO_PEERCRED` (`peer_cred().uid() == current_uid`), without `unsafe` code.
- It checks the frame limit `MAX_IPC_FRAME = 1 MiB` before allocating. It disconnects a peer that needs more than 10 seconds for the rest of a frame, or to read an answer.
- `SessionLeaseService` issues machine-wide `LeaseEpoch` values that only increase, and blocks changes while a move is `MoveState::Frozen`. `oms daemon serve` starts them at the current time in milliseconds, so they are also higher than those of an earlier daemon, unless the clock was set back in between.
- `ProviderSlotBroker` releases slots when a client disconnects, through connection guards.
- `AuthBrokerService` uses `redact_for_wire` and a redacted `fmt::Debug`, so `refresh_token`, `client_secret` and `dpop_private_key` never reach the socket or debug logs. `oms daemon serve` cannot refresh a credential. It returns an error and keeps the stored token.

### Session storage

`oms-storage-sqlite` relies on SQLite WAL with `PRAGMA synchronous = FULL`:

- Fenced commits are atomic.
- The coordinator and participant logs for two-phase moves use `0o700` parent directories and `0o600` files, and reject symlinks. A failed `Move2pcMachine::check_inv()` returns an error and does not panic.
- JSONL v3 and JSONL v4 imports either complete or change nothing.

### Credentials and model discovery

`ScopedHttpCredentialBroker` (`R19`):

- It binds each secret to origins and paths, a provider instance and account (`CredentialScope`), HTTP methods, a widest redirect policy and an optional expiry. A request that does not match is refused before the first hop and at each redirect.
- It refuses to put a credential in these headers: `host`, `cookie`, `content-length`, `transfer-encoding`, `connection`, `upgrade` and `te`.
- Callers cannot set `host`, `transfer-encoding` or `content-length`. When a secret is used, they also cannot set `authorization`, `proxy-authorization`, `x-api-key`, `cookie` or the credential header.
- It looks the secret up again on every redirect hop. The method that a redirect leads to must be allowed too.
- If a redirect leaves the origin, it drops the credential headers that the caller has set itself.
- It raises `capability_epoch` when a secret is revoked or its scope, methods, redirects or lifetime are narrowed.

All 9 model provider repos default to `RedirectPolicy::DenyAll`. They also accept `SameOriginOnly` and refuse `AllowListedOrigins`. The providers are OpenAI (Responses and Chat Completions), Anthropic Messages, Google Gemini, Amazon Bedrock, Ollama, Azure OpenAI, Google Vertex AI, OpenRouter and xAI Grok.

`oms-model-catalog` reads `~/.oms/agent/{config.yml, models.yml}`:

- It rejects symlinked files.
- It parses YAML under `#![forbid(unsafe_code)]` and never repeats source lines in errors.
- It registers each `apiKey` with `ScopedHttpCredentialBroker`, limited to one origin and path, `POST`, the OpenAI provider and the account of the key, with `RedirectPolicy::DenyAll`.
- It also registers each key of 8 bytes or more with `StreamingLiteralRedactor`. `max_pattern_bytes` grows to fit, so long OAuth2 or JWT tokens do not turn redaction off.
- `ResolvedLiveModelProfile` exposes only `SecretHandleId` values, and its `Debug` output prints `<redacted>`.

### Terminal UI and bridges

The terminal UI is `oms-frontend-tui`, started by `oms-cli` with `oms` or `oms tui`:

- `InteractiveTuiSession` talks to `SessionCoordinator`. `TerminalGuard` restores raw mode and the alternate screen on exit or panic.
- Paths are normalized before `RestrictedPaths` compares them with the restricted folders.
- `details_json`, `ToolOutcome`, `ToolProgress` and `provider_turn_error` are redacted recursively.
- Shutdown uses a `watch` channel. It cancels a running turn, which records its outcome in the journal, and stops confined tools.
- Approvals use the separate `TrustedTuiApprovalChannel`, which needs a `TrustedInputToken` (`R16`).
- Running `oms` from `$HOME` never registers `$HOME` as an unrestricted `BrokeredRoot`. Tools therefore cannot reach `grants.sqlite` or `~/.oms/agent/models.yml`. `oms run` refuses a `--workspace` that is `$HOME` or contains it. `oms tui` and `oms-next` refuse one that contains it.
- Local secrets are written to a new `0o600` temporary file (`O_CREAT | O_EXCL`), then moved into place with `rename`.

`oms-frontend-acp` and `oms-tool-mcp-bridge` narrow authority with `oms_kernel::delegate_capabilities` (`G_bridge ⊆ G_session`). `AcpPermissionGate` fails closed.

### Custom profile builds

`oms-profile-builder` implements `oms build --profile`.

- `compute_crate_tcb_digest` computes a binary Merkle SHA-256 over all regular files under `crate_dir`, except `target/` and `.git/` next to `Cargo.toml` and any `.DS_Store`. The tree has the RFC 6962 shape and its own hash prefixes.
- The audit scans `.rs` and `.inc` files, `[lib]` and `[[bin]]` targets, build scripts, and the files that `include!(...)` and `#[path = ...]` name for `unsafe`. A `path` inside `cfg_attr` counts too.
- It rejects symlinks, special files such as pipes, directives that use `..` or absolute paths to leave the crate, directives with a backslash, a colon or a control character, and untrusted store archives.
- It takes two names of files or directories for the same if the file system of the build could: without case, in another Unicode spelling, or on Windows as a short name.
- It also rejects a directive whose path is not one plain string literal, such as `include!(concat!(...))`, a directive that names no audited file, and source it cannot split into tokens. Crates that include generated code from `OUT_DIR` are therefore refused.
- `#![forbid(unsafe_code)]` counts only among the attributes at the start of the crate root. It does not count for a crate whose library could be a file with another spelling of the usual name, such as `src/LIB.rs`.
- The audit does not expand macros. It refuses a crate with macro variables if a macro of that crate writes the word `include` or `path`, or receives it in a call. The word `target` is refused there too if a source file next to `Cargo.toml` loads other files. The input side of a rule and variables that the rule declares, such as `$path`, do not count.
- If a macro of the crate could define or rename a macro under a name that the audit cannot read, or if an identifier is not ASCII, the rule covers every macro call in the crate.
- Crates that name an unstable macro feature such as `macro_metavar_expr_concat`, or have a `macro_rules!` rule that is not of the form `(...) => {...}`, are refused.
- Not covered: directives that a macro from another crate creates, including procedural macros, and data files outside the crate that `include_str!` or `include_bytes!` reads.
- `audit_crate_tcb` and `verify_static_module_against_opt_in` link a `TrustedStatic` module only if the operator's `tcb-opt-in.toml` (`TcbOptInManifest`) approves `(profile_name, module_id, crate_name, approved_tree_sha256)`. The generated binary has `#![forbid(unsafe_code)]`.
- `rust_constructor_expr` must match the grammar `ident (:: ident)* ("()")?` and equal `approved_constructor_expr`.
- `build.rs`, `proc-macro = true` and `unsafe` each need their own approval.
- `assemble_profile_bundle` writes `TCB_BUILD_ATTESTATION.json` (`TcbBuildAttestation`) with its own SHA-256 digest. It adds an Ed25519 signature when a signing key is given.
- The attestation records `rustc_version`, `verus_kernel_tree_sha256`, the digest and approved `rust_constructor_expr` of each static crate, and the digest of each `ConfinedComponent` and `ConfinedNative` artifact.

### High-privilege tools

The tools are `lsp`, `dap`, `re-disasm`, `ssh`, `browser`, `desktop`, and `board` with `beads`.

- They are not part of the engine, and their manifests declare the confined native trust class.
- When loaded from a store as `ConfinedNative`, they run as separate processes that speak length-prefixed Protobuf. Landlock, seccomp-BPF, `PR_SET_NO_NEW_PRIVS`, `openat2` and `kill_tree` on `-pgid` apply.
- A `ConfinedComponent` build would run in Wasmtime 51 without ambient WASI authority.
- Loaded tools need a `HostGrantStore` grant for the context, and the 10-field `ApprovalBinding` check.
- `oms-next` can also compile these tools in. It then registers them with `register_static`, so they run inside the host process as `TrustedStatic` and belong to its trusted code.
- A module with a tool that has the name of a built-in tool, or of a tool of another loaded module, is refused as a whole. The tool that was there first stays.

## Runtime obligations

The kernels only decide. The runtime crates must call them correctly: `oms-runtime`, `oms-security-runtime`, `oms-store`, `oms-storage-sqlite`, `oms-profile-builder`, `oms-wasm-host`, `oms-daemon`, `oms-admin`, `oms-cli`, and the provider, memory, middleware and frontend modules.

### One writer per session

- Each session has one `SessionCoordinator` in `oms-runtime`. It owns the `oms-kernel` state: `TurnBatch`, `FrontierScheduler`, `AuthorityLayers`, `ApprovalBinding` and `ContributionRecord`.
- This holds for `TrustedStatic`, `ConfinedRpc` and `ConfinedWasm` tools.
- I/O runs concurrently outside the reducer. Results are fed back one at a time.

### Dispatch order

The runtime follows this order for each effect (`B1`):

1. Freeze prompt and memory contributions with `ContributionRecord::freeze`. This includes `LocalMemorySystem` and `MnemopiMemorySystem`.
2. Prepare the call with `prepare_call`, using the SHA-256 `finalized_op_digest` taken after middleware has run. A built-in tool may derive the needed capabilities from the arguments with `Tool::invocation_capabilities`.
3. Evaluate `evaluate_policy` once for each needed capability. The `module` layer is narrowed to the part of the host grant that covers it, and the `invocation` layer to what the call resolved to.
4. Create the `ApprovalBinding`, through `TrustedApprovalChannel` or for a call that the policy allows without a prompt.
5. Commit `DispatchCommitted` (`MayHaveDispatched`) to SQLite WAL before any I/O. For a provider request, the same transaction stores the frozen request plan, moves its contributions to `Submitted` and reserves the IDs that are in use.
6. Read the policy and capability epochs from `grants.sqlite`, then check the live `(lease_epoch, policy_epoch, capability_epoch)`, the grant and `ApprovalBinding::revalidate`, just before I/O.
7. Start the call when the scheduler allows it and no earlier call with a conflicting footprint is still running. Append its outcome to the journal as soon as it is known.
8. Commit `flush_canonical_publications`, adopted receipts and the retention outbox together, under the fenced check.

A provider request is an effect like a tool call. Step 3 checks its origin and secret against the `admin` layer, with a `module` layer that holds only network and secret use. The user approves a provider by configuring it, so there is no prompt and the tool policy of the session does not apply. The frontend declares the origin and the secret with `SessionCoordinatorBuilder::with_provider_capabilities`. Without that declaration only the plan digest and the epochs are checked. A `/btw` side question and a provider-backed compaction summarization request follow the same steps with IDs of their own (sealed plan stored with `DispatchCommitted` before I/O, approval bound to `plan_digest`, cancellation/timeout enforcement, and journaled outcome and token usage), and neither enters the canonical transcript.

If the frontend declares capabilities for its provider, a fallback target or a summarizer with a provider of its own must declare them too. Its request is otherwise denied, because the `admin` layer would have nothing to check. A retry, a fallback or an overflow compaction starts only after the failure of the previous request is in the journal.

Pre-delta provider retry/fallback (`RetryFallbackChain` driven by the Verus-verified `oms_kernel::RetryController`) and pre-delta context-overflow compaction recovery run strictly before any observable stream delta is emitted downstream. Each retry or fallback attempt allocates a fresh effect ID and attempt ID and repeats steps 2–6 with its own frozen plan, capability/approval binding, and durable `DispatchCommitted` entry before any network I/O; once any delta has been emitted, retries, fallbacks, and overflow compaction are refused.

A prompt is needed if the call can write, start a program, use the network or a secret, append to a session, or delegate one of these. What the sandbox of a confined module allows counts too. The severity that a confined native module reports does not decide this. It can only raise the severity that the prompt shows. The severity of built-in tools and WebAssembly components is set by the host and can only add prompts.

After dispatch, only an answer of the tool itself counts as a failure. A lost connection, a timeout, a cancellation, a panic or a result that cannot be sent ends that call as `OutcomeUnknown`, and the other calls go on. A module built for wire protocol version 1 reports a panic like a failure of the tool.

If a run is dropped during a call, the host cancels the call and keeps listening until the cancel deadline. `observe_late_evidence` and the journal get the answer of the module, and the transcript keeps `OutcomeUnknown`. At exit, a program waits for such answers for 2 seconds before it stops the tools.

A provider error after dispatch never proves that the request was not sent, because a provider can fail after a redirect or a retry. The request becomes `OutcomeUnknown` and its contributions `DeliveryUnknown`, or `Acknowledged` if the provider had confirmed the request. Session memory that no completed exchange carried is sent again with the same frozen bytes under a new injection ID.

A provider response is journaled with the acknowledgement of its contributions before a tool runs. After a crash, recovery builds the exchange from the journal: finished calls keep their outcome, calls that may have run become `OutcomeUnknown`, and calls that were never committed become `Cancelled`. Any other incomplete dispatch becomes `OutcomeUnknown` or `DeliveryUnknown`. Nothing is ever replayed blindly. The same reconciliation runs before the next turn if a turn ended with an error in between.

### Redaction

- `StreamingLiteralRedactor` in `oms-security-runtime` calls `oms_redaction_kernel::{VerifiedLiteralRedactor, VerifiedMultiLiteralRedactor}`.
- Clones of a `StreamingLiteralRedactor` share one rule set. `protect` adds a secret at run time for all of them, and a rule is never removed. A stream that is already running applies a new rule to the bytes it has not emitted yet, by starting a verified redactor with the new rules on them. The swap itself is unverified code.
- The AWS credential chain registers every secret key and token it resolves before it is first used, so keys from a profile, SSO, STS or instance metadata are redacted like keys from the environment.
- User prompts, prompt contributions, provider text, tool arguments, canonical blocks, journaled provider results and `TrajectoryEvent` payloads are scrubbed before they are stored, sent or emitted. A tool still runs with the original arguments, and `finalized_op_digest` covers those.
- Contributions stored by older versions are scrubbed again when a provider loads them.
- An approval prompt shows the tool arguments after the same redaction. Long values are cut one by one, to 4 KiB in total, with a note of how many bytes are missing. At most 64 arguments are shown, with a note of how many are left out. Further lines of a value are indented, and invisible characters are shown as U+FFFD.
- Keys shorter than 8 bytes (`MIN_REDACTED_KEY_BYTES`) are not redacted from this text, because a placeholder such as `local` would garble it. `ScopedHttpCredentialBroker` still holds them and scrubs them from its error messages.
- Events go to each `TrajectoryObserver` without blocking. `ObservationalObserver` also replaces the OS username with a deterministic 3-word placeholder before sending over WebSocket.

### Signatures and archives

- `SignedTufRole::count_valid_signatures` in `oms-store` counts each signer once, by `key_id` and by normalized 32-byte Ed25519 public key. Only then does it pass `valid_sigs` to `TufVerifierState`.
- `validate_archive_with_kernel` passes each tar entry's path components, decompressed size and `normalized_path_hash` to `oms_store_kernel::ArchiveBudget::admit_entry`. This happens before the confined extraction.

### Memory deletion

`SqliteSessionStore::erase_memory_scope` deletes the memory of a scope from all sessions in one transaction.

- It advances the lease epoch of every session of the scope except the caller's own. An open session fails at its next write and must be resumed.
- A retention record keeps the scope that its session had when the exchange was made. Resuming a session in another project does not move its old exchanges there.
- A provider response that recovery adopts from the journal keeps the time of its journal entry in its retention records. The backends refuse records from before the last deletion of the scope, and the runtime then deletes the refused record.
- Contributions of middleware are instructions and are not deleted.

### Session moves

The code is in `oms-storage-sqlite::move_2pc`.

- `SqliteSessionStore` checks every write (`check_and_bump_fence_tx`, `validate_fenced_mutation`) with `oms_move_kernel::validate_fenced_write_on_node`.
- A write is admitted if and only if `move_state == MoveState::Active` (`NodeMoveMode::Active`), `lease_valid == 1`, `lease_holder == writer_id`, `lease_epoch == expected_lease_epoch` and `revision == expected_rev`.
- These functions drive `oms_move_kernel::Move2pcMachine` inside `BEGIN IMMEDIATE` transactions, and check `Move2pcMachine::check_inv()` before and after each phase:
  - `prepare_source_move_out`
  - `prepare_dest_move_in`
  - `TwoPhaseMoveCoordinator::record_commit_decision`
  - `commit_dest_move_in`
  - `finalize_source_moved_out`
  - `abort_two_phase_move`
  - `recover_two_phase_session_move`
- The commit decision is stored in `move_2pc_transactions`, in SQLite WAL with `PRAGMA synchronous = FULL`.
- `SessionMoveBundle` hashes the whole session (`SnapshotVersion::V4`): `sessions` metadata with `pinned`, `session_uuid`, and the ID counters, `canonical_transcript`, `execution_journal`, `injection_receipts` with their `provider_effect_id`, `retention_outbox` with the scope of each record, `replay_attachments`, `branch_metadata`, `entry_labels`, `session_checkpoints`, `context_reset_boundaries`, and scoped `blobs`.
- Digests from older builds (versions 1 through 3) omit newer tables or metadata fields. Version 3 omits `pinned`, `session_uuid` and the branch, label, checkpoint and reset-boundary tables. Versions 1 and 2 also omit replay attachments, ID counters and retention scopes, and version 1 also omits `provider_effect_id`. A move that such a build prepared fails with `SessionMoveError::OutdatedSnapshot` and can only be aborted. If that build had already recorded the commit, recovery checks the staged rows against the older digest and finishes the move.
- The destination stores every blob and checks its SHA-256 before staging rows (`PreparedInbound`, `lease_valid = 0`).
- `staged_digest` is computed again from the staged rows. A changed payload or blob fails with `SessionMoveError::DigestMismatch` and rolls back before activation.

### Board, memory and compaction

- `oms-tool-board` calls `oms-board-kernel` for board operations: `BoardGovernanceState::evaluate_may_write`, `WatermarkClock`, `scopes_overlap` and `validate_rollup_provenance`.
- `oms-tool-board` calls `oms-beads-kernel` for bead operations: `BeadsGraphState`, `close_bead`, `atomic_claim_bead`, `check_edge_would_create_cycle`, `BeadsGraphState::compute_effective_priorities` and `compute_page_bounds`.
- `oms-memory-mnemopi` calls `oms-mnemopi-kernel`: `BeliefLedgerState`, `RewardCounter::conservative_reward_score_bp`, `fuse_five_voices` and `rrf_term`. Superseded, contradicted and retracted beliefs must not appear in recall.
- `SessionCoordinator` compaction in `oms-runtime` calls `select_minimal_shake_stage` and `find_valid_middle_cut` from `oms-compaction-kernel`, and `plan_compaction` from `oms-kernel`.
- `oms-storage-sqlite` calls `oms_compaction_kernel::is_valid_exchange_cut` in `branch_from_entry` and `fork_session_at_entry` using `assign_atomic_exchange_groups` (shared with `oms-runtime` compaction staging). The groups constructed by `assign_atomic_exchange_groups` are not verified.
- `plan_compaction` keeps exchanges whole only if the entries of a group are adjacent and protected together. `exchange_group_ids`, `compute_protected_flags` and `protect_provider_spans` in the coordinator must build them that way. They also cover the `atomic_exchange_groups` and `protected_spans` of the provider. This is not verified.
- The projection of the last compaction epoch is stored in the journal and used again after a resume. Rebuilding it is not verified.
- `oms-middleware-core` uses the same kernel for `ShakeCompaction` and `HandoffCompaction`: `ShakeSpanItem`, `select_minimal_shake_stage`, `is_valid_exchange_cut` and `find_valid_middle_cut`.
- `oms-tool-desktop` uses it in `coords`: `MAX_CAPTURE_W`, `MAX_CAPTURE_H`, `fit_standard_capture_dimensions` and `map_model_point_to_native`.

### Keys in the UI

`oms-next` and `oms-cli` connect `oms-model-catalog` (`ScopedHttpCredentialBroker`, `StreamingLiteralRedactor`) and `oms-frontend-tui::InteractiveTuiSession` (`TrustedTuiApprovalChannel`, `R16`) to `SessionCoordinator`. API keys must not reach stdout, stderr, thinking streams, UI frames or SQLite transcripts. The `run` commands also remove terminal control sequences from model and tool text before they print it.

## Runtime integration

Core kernels are always linked into `oms-next`. The others are linked when the named feature is on.

| Kernel | Linked | Called from |
| --- | --- | --- |
| `oms-kernel` | Core | `oms-runtime`, `oms-daemon`, `oms-next`, `oms-frontend-acp`, `oms-tool-dap`, `oms-tool-lsp`, `oms-tool-mcp-bridge` |
| `oms-move-kernel` | Core | `oms-storage-sqlite`. `oms-admin` uses its ID types |
| `oms-redaction-kernel` | Core | `oms-security-runtime` |
| `oms-store-kernel` | Core | `oms-store` |
| `oms-compaction-kernel` | Core | `oms-runtime`, `oms-storage-sqlite` (historical branch/fork cut validation), and optionally `oms-middleware-core` (`ShakeCompaction`, `HandoffCompaction`) and `oms-tool-desktop` (`coords`) |
| `oms-beads-kernel` | Feature `tool-board` | `oms-tool-board` (`beads`) |
| `oms-board-kernel` | Feature `tool-board` | `oms-tool-board` (`board`) |
| `oms-mnemopi-kernel` | Feature `memory-mnemopi` | `oms-memory-mnemopi` (`beliefs`, `rewards`, `recall`) |
