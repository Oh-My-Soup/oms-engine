# Trusted Computing Base (`TCB.md`) — `oms-kernel` (Phase 1A)

This document defines the exact **Trusted Computing Base (TCB)**, **environmental assumptions (`R1`)**, **machine-checked conditional guarantees**, and **Kernel ↔ Runtime Refinement Boundary** for `oms-kernel`, as required by [RFC-0001 (v5)](./docs/RFC-0001.md).

---

## 1. Pinned Verification Toolchain

`oms-kernel` is verified under a pinned, deterministic Linux verification toolchain independent of ambient host toolchains:

| Component | Pinned Version |
|---|---|
| Rust compiler (`rust-toolchain.toml`) | `rustc 1.100.1` (`20ddd0171 2026-11-25`) |
| Verus verifier (`verus` / `cargo-verus`) | `0.2026.12.13.c2ee748` |
| `vstd` standard proof library | `=0.0.0-2026-12-13-1030` |
| SMT solver (`z3`) | `4.16.0` (manylinux) |

### Proof Hygiene Rules (CI-Enforced by `scripts/verify-kernel.sh`)
1. `#![forbid(unsafe_code)]` is enforced at crate root (`crates/oms-kernel/src/lib.rs`).
2. **Zero** `assume(...)`, **zero** `admit()`, **zero** `#[verifier::external_body]`, **zero** `#[verifier::external]`, and **zero** `unsafe` blocks exist anywhere in `crates/oms-kernel/src/`.
3. **Executable Correspondence**: Production builds (`cargo build` / `cargo test`) and verified builds (`cargo-verus verify`) execute the **exact same Rust reducer code**. `#[cfg(verus_only)]` is permitted *only* for ghost trait specifications (`vstd::std_specs::cmp::PartialEqSpecImpl`) and `cfg(not(verus_only))` is banned by CI.

---

## 2. Machine-Checked Conditional Theorems (Inside Verus)

| Module | Machine-Checked Guarantees | Non-Vacuity & Proof Module |
|---|---|---|
| `ids` | All 15 RFC-0001 typed IDs (`EngineId`..`Revision`) and supporting IDs use checked non-wrapping arithmetic; `CheckedIdCounter` and typed allocators produce strictly increasing, pairwise-distinct IDs, never wrap or reuse, and return `Err(KernelError::IdExhausted)` at `u64::MAX`. | `ids::lemma_allocated_ids_pairwise_distinct` |
| `turn` | Single-call `EffectCall` and multi-call `TurnBatch` enforce the exact RFC-0001 v5 transition graph (`Proposed → Prepared → Authorized → DispatchCommitted → {Dispatched \| Denied \| Cancelled \| OutcomeUnknown}`, `Dispatched → {Completed \| Failed \| Cancelled \| OutcomeUnknown} → Recorded`, plus pre-commit `Failed`/`Denied`/`Cancelled`); `Recorded` is absorbing (late replies return `Err(AlreadyRecorded)` and never append a second outcome); `CancelAck` without `NonExecutionProof::ProvenNotStarted` MUST transition to `OutcomeUnknown`; `flush_canonical_publications` covers every host-owned call requiring response in strict canonical call order `0..n` even on reverse-order completion while skipping provider-owned calls; all error outcomes satisfy `code_len > 0 && message_len > 0`; `ContributionRecord` proves `delivered_at.is_some()` holds **iff** state is `Acknowledged` or `CanonicallyAdopted` (never inferred from `Submitted`/`MayHaveDispatched`) while preserving `frozen_content_digest` immutably. | `proof::turn::{lemma_reachable_success_trace, lemma_reachable_unknown_recovery, lemma_reachable_denied_trace, verified_single_call_end_to_end_trace, verified_contribution_lifecycle_trace}` |
| `queue` | `SteeringQueue` preserves item ownership across `Queued → Claimed → Submitted → {Accepted \| Rejected \| Uncertain} → {Recorded \| Restored}` with zero loss, zero duplication (strictly increasing `id` and `seq_no`), exclusive single active ownership, immediate live-steering continuation invalidation on `Uncertain`, and FIFO monotonicity freeze whenever any item is deferred/restored (`FifoOrderFrozen`). | `proof::queue::{lemma_queue_zero_duplication, lemma_uncertain_invalidates_live_steering_continuation, verified_queue_happy_path_trace, verified_queue_uncertain_and_fifo_freeze_trace}` |
| `schedule` | `FrontierScheduler` maintains O(1) compact frontier cursors proven strictly equivalent (`<==>`) to pairwise `effect_waits_for(later, earlier)`; dependency paths strictly increase index (acyclicity); Conditional Progress (`B2`) guarantees unfinished work implies an explicitly witnessed `Running`, `Eligible`, or `ExternalDependencyBlocked` operation. | `proof::schedule::{lemma_scheduling_barrier_matrix, lemma_scheduler_compact_refines_pairwise, lemma_scheduler_dag_acyclic, lemma_scheduler_b2_conditional_progress, verified_scheduler_trace}` |
| `authority` | `CapabilitySet` (9 permissions + `resource_scope` + `secret_scope`) forms a meet-semilattice under `intersect`/`subset_of`; `AuthorityLayers::effective` computes exact 6-layer GLB `G_admin ∩ G_user ∩ G_module ∩ G_session ∩ G_parent ∩ G_invocation`; default-deny admission (`requested ⊆ G_effective`); delegation non-amplification (`G_child ⊆ G_parent`, plus strict attenuation `⊂`); precedence (`ToolDeny`/`UserDeny` always precede `RestrictedFolder` even under `Yolo`, and `RestrictedFolder` always produces `Prompt { cacheable: false, extension_answerable: false }`); 10-field `ApprovalBinding` rejects untrusted channels (`FrontendExtension`) and returns `Err(ApprovalInvalidated)` on ANY field mismatch (including arg mutation changing `finalized_op_digest` or stale `lease_epoch`); `PublicEvent` omits raw secret fields by construction and exposes secret handles strictly when authorized. | `proof::authority::{lemma_capability_intersect_is_glb, lemma_effective_authority_exact_six_layer_meet, lemma_default_deny_when_any_layer_empty, lemma_delegation_non_amplification_transitive, lemma_arg_mutation_invalidates_approval, lemma_stale_lease_epoch_invalidates_approval, lemma_resource_or_epoch_change_invalidates_approval, verified_policy_precedence_witness, verified_public_event_projection_witness}` |
| `session` | `SessionArena` maintains `idx == i` and `parent < idx` (DAG acyclicity proven by strictly decreasing index); `walk_branch_oldest_first` terminates by decreasing index; `check_fenced_cas` admits mutations **iff** `observed_rev == expected_rev && lease.holder == writer_id && lease.epoch == expected_epoch && lease.is_valid && move_state.permits_mutation() && observed_rev < u64::MAX`; `plan_compaction` rejects stale source revisions, stays on the selected branch, never splits non-zero `exchange_group_id` atomic exchanges, preserves all `protected` entries, satisfies widened integer budget `5 * retained_cost <= 4 * context_limit` without overflow, and returns `CompactionBudgetInfeasible` when no valid cut fits. | `proof::session::{lemma_session_arena_acyclic, lemma_fenced_cas_rejects_any_violation, lemma_compaction_budget_monotone, verified_session_arena_trace}` |
| `retry` | `RetryController` over a fixed finite candidate universe proves every retry transition (`try_next_candidate`, `retry_current_with_budget`, `start_next_round_with_budget`) strictly decreases the well-founded lexicographic rank `(remaining_budget, remaining_unattempted_candidates)`, ruling out infinite reset cycles and guaranteeing finite exhaustion. | `proof::retry::{lemma_lex_lt_strict_order, lemma_lex_well_founded_no_infinite_descent, verified_retry_controller_trace}` |

---

## 3. Explicit Environmental Assumptions (Outside the Verus Proof)

In accordance with RFC-0001 §1 (`R1`) and §3.2, Verus proves **conditional** theorems over `oms-kernel` decisions and state transitions. The following components form the surrounding TCB and are explicitly **outside** the Verus proof:

1. **Toolchain & Verifier Soundness**: Correctness of `rustc`, LLVM code generation, Verus VIR lowering, `vstd` specifications of `Vec`/primitives, and Z3 SMT solving.
2. **OS Confinement & Hardware Integrity**: Linux Landlock / seccomp / namespaces / `NO_NEW_PRIVS` / rlimits, macOS Seatbelt, Windows AppContainer/Job Objects, and host kernel memory/process isolation. Compromised modules' covert timing or side-channel exfiltration is outside the kernel proof.
3. **Storage Transactionality & Crash Durability**: SQLite WAL atomic commits, `fsync` durability, cross-process file locking, and crash-safe execution journal persistence (`oms-storage-sqlite`).
4. **Cryptographic Primitive Soundness**: Collision resistance and preimage resistance of SHA-256 (used by the runtime to compute `Digest256` values passed into `oms-kernel`), Ed25519 signature verification, and TUF metadata authentication (`oms-store`).
5. **External Tool, Provider & Network Liveness/Honesty**: Whether an external tool faithfully executes its advertised behavior, whether remote providers or HTTP services respond in bounded time, or whether an external operation has exactly-once real-world side effects (the kernel proves *at-most-once transcript adoption*, not impossible exactly-once distributed execution).
6. **Trusted Static Modules & Trusted Approval UI**: Any `TrustedStatic` in-process module and the dedicated host trusted approval UI channel are explicitly part of the runtime TCB.

---

## 4. Kernel ↔ Runtime Refinement Boundary

Wave 2 runtime crates (`oms-runtime`, `oms-storage-sqlite`, `oms-provider-openai`, `oms-memory-local`, `oms-wire`) MUST uphold the following audited refinement obligations when driving `oms-kernel`:

1. **Serialized Mutation Authority**: Each session has a single serialized coordinator (`oms-runtime`) owning mutable `oms-kernel` state (`TurnBatch`, `SteeringQueue`, `FrontierScheduler`, `SessionArena`, `RetryController`). Concurrent I/O executes strictly *outside* the kernel reducer and feeds completion/failure/recovery events back serially.
2. **Exact Linearization Sequence (`B1`)**:
   - Before external dispatch: freeze prompt/memory contributions (`ContributionRecord::freeze`), prepare call (`prepare_call` with SHA-256 `finalized_op_digest` computed over finalized post-middleware arguments), evaluate `evaluate_policy` and mint `ApprovalBinding` exclusively over `ApprovalChannel::TrustedApprovalUi`, call `authorize_call`, persist `MayHaveDispatched` durably to SQLite WAL, and transition `commit_dispatch_call` + `ContributionRecord::submit`.
   - At broker pre-I/O boundary: re-derive live `ApprovalContext` (including current storage `lease_epoch`, `policy_epoch`, `capability_epoch`, and canonical resolved resource handle ID) and call `ApprovalBinding::revalidate`. On `Err(ApprovalInvalidated)`, refuse I/O and record `reject_post_commit_call(idx, NonExecutionProof::ProvenNotStarted, err)`.
   - On crash recovery: any journal entry in `DispatchCommitted` (`MayHaveDispatched`) or `Dispatched` without authoritative non-execution proof or durable terminal outcome MUST call `recover_uncertain_call` (`OutcomeUnknown`) and `ContributionRecord::mark_delivery_unknown` — **never** auto-replaying non-idempotent effects.
   - On canonical adoption: execute `flush_canonical_publications` and commit the resulting `PublishedOutcome`s, `ContributionRecord::adopt_canonically` updates, and retention outbox entries in one atomic SQLite WAL transaction guarded by `check_fenced_cas`.
3. **Honest `NonExecutionProof` Construction**: The runtime may pass `NonExecutionProof::ProvenNotStarted` **only** when the host broker itself rejected execution prior to issuing any OS/network/RPC dispatch call or received cryptographically/authoritatively verified pre-start cancellation proof. Unverified `CancelAck` frames MUST pass `NonExecutionProof::NoNonExecutionProof`.
4. **Honest Digest & Scope Mapping**:
   - `Digest256::from_bytes` MUST receive genuine SHA-256 digests of canonical finalized operation representations and frozen rendered contribution bytes.
   - `ResourceScope::Single(id)` and `ResourceId` MUST map injectively from canonical resolved host resource identities (e.g., opened directory-FD / canonical path / origin tuple) — never raw uncanonicalized strings.
   - `ApprovalChannel::TrustedApprovalUi` MUST be constructed only by the host's trusted approval channel, never exposed to `oms.frontend` extension RPC handlers.
5. **Public Event Egress Gate**: All events emitted to frontends, observers, or diagnostic logs MUST pass through `project_public_event` / `project_unprivileged_public_event` (plus the streaming redactor for text streams) so raw secrets and unauthorized `SecretHandleId`s never cross the trust boundary.
