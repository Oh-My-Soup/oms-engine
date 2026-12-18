# Trusted Computing Base (`TCB.md`) — OMS v2 Verified Kernels & Runtime Boundaries (Phases 1 & 2)

This document defines the exact **Trusted Computing Base (TCB)**, **environmental assumptions (`R1`)**, **machine-checked conditional guarantees across all 3 Verus-verified kernels (`771` total verified items)**, **Phase 2 confinement/coordination trust boundaries**, and **Kernel ↔ Runtime Refinement Obligations** for OMS v2 (`oms-next`), strictly per [RFC-0001 (v5)](./docs/RFC-0001.md).

---

## 1. Pinned Verification Toolchain & Proof Hygiene

All three executable verification kernels (`oms-kernel`, `oms-redaction-kernel`, and `oms-store-kernel`) are verified under a pinned, deterministic Linux verification toolchain independent of ambient host toolchains:

| Component | Pinned Version |
|---|---|
| Rust compiler (`rust-toolchain.toml`) | `rustc 1.100.1` (`20ddd0171 2026-11-25`) |
| Verus verifier (`verus` / `cargo-verus`) | `0.2026.12.13.c2ee748` |
| `vstd` standard proof library | `=0.0.0-2026-12-13-1030` |
| SMT solver (`z3`) | `4.16.0` (manylinux) |

### Verified Kernel Inventory (`771` Verified Items, `0` Errors)

| Verified Kernel Crate | Verified Items | Verification Script | Primary Domain |
|---|---:|---|---|
| `crates/oms-kernel` | **585** | `scripts/verify-kernel.sh` | Turn lifecycle, batch ordering, steering queue, frontier scheduler, 6-layer capability semilattice, TOCTOU-free `ApprovalBinding`, fenced session DAG & compaction |
| `crates/oms-redaction-kernel` | **62** | `scripts/verify-phase2-kernels.sh` | Single- and multi-literal bounded streaming secret redaction (Prefix Safety + Byte-for-Byte EOF Equivalence) |
| `crates/oms-store-kernel` | **124** | `scripts/verify-phase2-kernels.sh` | TUF threshold root rotation & monotonic rollback/mix-and-match defense, archive path containment & byte/entry/collision budgets, project shadowing & context-bound grant admission |
| **Total** | **771** | `/home/oms/oms-next/scripts/verify-all.sh` | **100% machine-checked executable Rust reducers** |

### Proof Hygiene Rules (CI-Enforced by `scripts/verify-kernel.sh` & `scripts/verify-phase2-kernels.sh`)
1. `#![forbid(unsafe_code)]` is enforced at crate root in `oms-kernel`, `oms-redaction-kernel`, and `oms-store-kernel`.
2. **Zero** `assume(...)`, **zero** `admit()`, **zero** `#[verifier::external_body]`, **zero** `#[verifier::external]`, **zero** `external_fn_specification` / `external_type_specification`, and **zero** `unsafe` blocks exist anywhere in any verified kernel crate.
3. **Executable Correspondence**: Production builds (`cargo build` / `cargo test`) and verified builds (`cargo-verus verify`) execute the **exact same Rust reducer code**. `#[cfg(verus_only)]` is permitted *only* for ghost trait specifications or ghost spec re-exports, and `cfg(not(verus_only))` is banned by CI.

---

## 2. Machine-Checked Conditional Theorems (Inside Verus)

### 2A. Core Runtime Kernel — `oms-kernel` (`585` Verified Items)

| Module | Machine-Checked Guarantees | Non-Vacuity & Proof Module |
|---|---|---|
| `ids` | All 15 RFC-0001 typed IDs (`EngineId`..`Revision`) and supporting IDs use checked non-wrapping arithmetic; `CheckedIdCounter` and typed allocators produce strictly increasing, pairwise-distinct IDs, never wrap or reuse, and return `Err(KernelError::IdExhausted)` at `u64::MAX`. | `ids::lemma_allocated_ids_pairwise_distinct` |
| `turn` | Single-call `EffectCall` and multi-call `TurnBatch` enforce the exact RFC-0001 v5 transition graph (`Proposed → Prepared → Authorized → DispatchCommitted → {Dispatched \| Denied \| Cancelled \| OutcomeUnknown}`, `Dispatched → {Completed \| Failed \| Cancelled \| OutcomeUnknown} → Recorded`, plus pre-commit `Failed`/`Denied`/`Cancelled`); `Recorded` is absorbing (late replies return `Err(AlreadyRecorded)` and never append a second outcome); `CancelAck` without `NonExecutionProof::ProvenNotStarted` MUST transition to `OutcomeUnknown`; `flush_canonical_publications` covers every host-owned call requiring response in strict canonical call order `0..n` even on reverse-order completion while skipping provider-owned calls; all error outcomes satisfy `code_len > 0 && message_len > 0`; `ContributionRecord` proves `delivered_at.is_some()` holds **iff** state is `Acknowledged` or `CanonicallyAdopted` (never inferred from `Submitted`/`MayHaveDispatched`) while preserving `frozen_content_digest` immutably. | `proof::turn::{lemma_reachable_success_trace, lemma_reachable_unknown_recovery, lemma_reachable_denied_trace, verified_single_call_end_to_end_trace, verified_contribution_lifecycle_trace}` |
| `queue` | `SteeringQueue` preserves item ownership across `Queued → Claimed → Submitted → {Accepted \| Rejected \| Uncertain} → {Recorded \| Restored}` with zero loss, zero duplication (strictly increasing `id` and `seq_no`), exclusive single active ownership, immediate live-steering continuation invalidation on `Uncertain`, and FIFO monotonicity freeze whenever any item is deferred/restored (`FifoOrderFrozen`). | `proof::queue::{lemma_queue_zero_duplication, lemma_uncertain_invalidates_live_steering_continuation, verified_queue_happy_path_trace, verified_queue_uncertain_and_fifo_freeze_trace}` |
| `schedule` | `FrontierScheduler` maintains O(1) compact frontier cursors proven strictly equivalent (`<==>`) to pairwise `effect_waits_for(later, earlier)`; dependency paths strictly increase index (acyclicity); Conditional Progress (`B2`) guarantees unfinished work implies an explicitly witnessed `Running`, `Eligible`, or `ExternalDependencyBlocked` operation. | `proof::schedule::{lemma_scheduling_barrier_matrix, lemma_scheduler_compact_refines_pairwise, lemma_scheduler_dag_acyclic, lemma_scheduler_b2_conditional_progress, verified_scheduler_trace}` |
| `authority` | `CapabilitySet` (9 permissions + `resource_scope` + `secret_scope`) forms a meet-semilattice under `intersect`/`subset_of`; `AuthorityLayers::effective` computes exact 6-layer GLB `G_admin ∩ G_user ∩ G_module ∩ G_session ∩ G_parent ∩ G_invocation`; default-deny admission (`requested ⊆ G_effective`); delegation non-amplification (`G_child ⊆ G_parent`, plus strict attenuation `⊂`); precedence (`ToolDeny`/`UserDeny` always precede `RestrictedFolder` even under `Yolo`, and `RestrictedFolder` always produces `Prompt { cacheable: false, extension_answerable: false }`); 10-field `ApprovalBinding` rejects untrusted channels (`FrontendExtension`) and returns `Err(ApprovalInvalidated)` on ANY field mismatch (including arg mutation changing `finalized_op_digest` or stale `lease_epoch`); `PublicEvent` omits raw secret fields by construction and exposes secret handles strictly when authorized. | `proof::authority::{lemma_capability_intersect_is_glb, lemma_effective_authority_exact_six_layer_meet, lemma_default_deny_when_any_layer_empty, lemma_delegation_non_amplification_transitive, lemma_arg_mutation_invalidates_approval, lemma_stale_lease_epoch_invalidates_approval, lemma_resource_or_epoch_change_invalidates_approval, verified_policy_precedence_witness, verified_public_event_projection_witness}` |
| `session` | `SessionArena` maintains `idx == i` and `parent < idx` (DAG acyclicity proven by strictly decreasing index); `walk_branch_oldest_first` terminates by decreasing index; `check_fenced_cas` admits mutations **iff** `observed_rev == expected_rev && lease.holder == writer_id && lease.epoch == expected_epoch && lease.is_valid && move_state.permits_mutation() && observed_rev < u64::MAX`; `plan_compaction` rejects stale source revisions, stays on the selected branch, never splits non-zero `exchange_group_id` atomic exchanges, preserves all `protected` entries, satisfies widened integer budget `5 * retained_cost <= 4 * context_limit` without overflow, and returns `CompactionBudgetInfeasible` when no valid cut fits. | `proof::session::{lemma_session_arena_acyclic, lemma_fenced_cas_rejects_any_violation, lemma_compaction_budget_monotone, verified_session_arena_trace}` |
| `retry` | `RetryController` over a fixed finite candidate universe proves every retry transition (`try_next_candidate`, `retry_current_with_budget`, `start_next_round_with_budget`) strictly decreases the well-founded lexicographic rank `(remaining_budget, remaining_unattempted_candidates)`, ruling out infinite reset cycles and guaranteeing finite exhaustion. | `proof::retry::{lemma_lex_lt_strict_order, lemma_lex_well_founded_no_infinite_descent, verified_retry_controller_trace}` |

### 2B. Streaming Secret Redaction Kernel — `oms-redaction-kernel` (`62` Verified Items)

| Module | Machine-Checked Guarantees | Non-Vacuity & Proof Module |
|---|---|---|
| `single` | `VerifiedLiteralRedactor` maintains a bounded lookahead holdback buffer (`<= secret.len() - 1` bytes), proving **Prefix Safety** (under delimited non-overlapping replacement tokens, no intermediate emitted byte prefix ever contains `secret`, even across arbitrary 1-byte chunk splits) and **Byte-for-Byte EOF Equivalence** (`emitted ++ finish() == spec_redact_whole(full_stream)`). | `proof::{verified_single_chunk_split_trace, lemma_single_prefix_safety}` |
| `multi` | `VerifiedMultiLiteralRedactor` generalizes bounded holdback across arbitrary finite sets of `LiteralRule`s with overlapping prefixes, proving greedy leftmost longest-match **Byte-for-Byte EOF Equivalence** (`emitted ++ finish() == spec_redact_multi_whole(rules, full_stream)`) and bounded memory holdback `<= max_pattern_len - 1`. | `proof::{verified_multi_overlap_trace}` |

### 2C. TUF, Archive & Multi-Store Kernel — `oms-store-kernel` (`124` Verified Items)

| Module | Machine-Checked Guarantees | Non-Vacuity & Proof Module |
|---|---|---|
| `tuf` | `TufVerifierState` proves valid bootstrap (`threshold >= 1`, `threshold <= key_ids.len()`, pairwise-distinct keys, `now < expires_at`), sequential `N -> N+1` root rotation requiring threshold quorums from **both** old root `N` and new root `N+1`, strict monotonic high-water rollback defense across `(root, timestamp, snapshot, targets)`, consistent snapshot-to-targets version binding (preventing mix-and-match attacks), role freshness (`now < expires_at`), and `ActivatedTarget` emission **iff** `computed_artifact_digest == targets.target_digest`. | `proof::{verified_tuf_happy_and_rotation_trace, verified_tuf_rollback_and_mix_rejected}` |
| `archive` | `validate_relative_components` and `ArchiveBudget` prove every admitted tar entry is strictly relative, non-empty, bounded in depth (`<= MAX_DEPTH`) and component length (`<= MAX_COMPONENT_LEN`), free of `.`, `..`, `/`, `\`, NUL, and Windows/POSIX reserved device names (case-insensitive), free of case/normalization path collisions (`normalized_path_hash`), and within checked non-overflowing file-count and decompressed-byte budgets. | `proof::{verified_archive_containment_and_budget_trace}` |
| `shadowing` | `resolve_project_shadowing` and `evaluate_grant_store_admission` prove untrusted project candidates cannot shadow user/admin modules unless `ProjectModuleState::ExplicitlyEnabled` holds, and host grant admission succeeds **iff** exact `(trust_root_id, publisher_id, module_id, artifact_digest, context_scope_digest)` match, `grant.policy_epoch == current_policy_epoch`, and `requested_caps ⊆ granted_caps` (zero cross-project or cross-digest grant inheritance). | `proof::{verified_shadowing_and_grant_isolation_trace}` |

---

## 3. Explicit Environmental Assumptions & Phase 2 Trust Boundaries (`R1`)

In accordance with RFC-0001 §1 (`R1`), §3.2, §4.3, and §5, Verus proves **conditional** theorems over the three kernel crates' executable reducers. The surrounding enforcement mechanisms form the audited runtime TCB outside Verus:

1. **Toolchain & Verifier Soundness**: Correctness of `rustc 1.100.1`, LLVM code generation, Verus `0.2026.12.13.c2ee748` VIR lowering, `vstd`, and `z3 4.16.0`.
2. **`ConfinedNative` OS Confinement (`oms-confinement`, `oms-platform-fs-safe`)**: Linux Landlock ABI v1+, seccomp-BPF syscall filtering, `PR_SET_NO_NEW_PRIVS`, process-group isolation (`kill_tree(-pgid)`), and `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` filesystem traversal confinement.
3. **`ConfinedComponent` Wasmtime 51 Component Model Boundary (`oms-wasm-host`)**:
   - Correctness of Wasmtime `51.0` Cranelift code generation, linear memory sandboxing, fuel accounting, `StoreLimits` enforcement, and epoch interruption.
   - Guests execute against WIT world `oms:plugin@0.1.0/tool-plugin` with **zero ambient WASI p2 authority** (no preopened directories, no env/args, no network/sockets, fixed zero clocks) inside a fresh per-invocation `wasmtime::Store` (`B5`).
   - All host filesystem access traverses `oms:plugin/host-caps` -> `ConfinedFsCapBroker` stamped with `(lease_epoch, policy_epoch, capability_epoch)` and bounded by per-invocation `max_host_calls` and `max_output_bytes`.
4. **TUF Remote Multi-Store & Durable State (`oms-store`)**:
   - Collision/preimage resistance of SHA-256 and unforgeability of Ed25519 (`ed25519-dalek`) threshold signature verification.
   - `TufStateStore` (`tuf_state.sqlite` in SQLite WAL `0o600` outside project directories) durably persists rotated roots and monotonic high-water marks `(high_water_root, high_water_timestamp, high_water_snapshot, high_water_targets)` across restarts so `TufVerifierState` cannot be rolled back by process restarts.
   - `TufRemoteClient` enforces `reqwest::redirect::Policy::none()` (`RedirectPolicy::DenyAll`), bounded response body reads, and non-TUF remote URL fail-closed rejection (`R20`).
5. **Per-User Coordination Daemon (`oms-daemon`)**:
   - Bound exclusively to a per-user `0o600` Unix Domain Socket enforcing pre-allocation `MAX_IPC_FRAME = 1 MiB` frame caps.
   - `SessionLeaseService` issues machine-wide monotonic `LeaseEpoch`s and gates mutations during 2PC `MoveState::Frozen`; `ProviderSlotBroker` releases cross-process concurrency slots automatically on UDS disconnect via RAII connection guards; `AuthBrokerService` enforces `redact_for_wire` so `refresh_token`, `client_secret`, and `dpop_private_key` never cross the UDS wire.
6. **Storage Transactionality, Credential Brokers & Frontend Channel Separation (`R16`, `R19`)**:
   - SQLite WAL (`PRAGMA synchronous = FULL`) atomic fenced CAS commits and all-or-nothing JSONL v3 / JSONL v4 migration transactions (`oms-storage-sqlite`).
   - `ScopedHttpCredentialBroker` origin/path binding and `RedirectPolicy::DenyAll` across OpenAI Responses, Anthropic Messages, and Google Gemini providers.
   - Physical separation of `TrustedTuiApprovalChannel` (`TrustedInputToken` in `oms-frontend-tui`) from unprivileged UI views/TSP frames, and `oms_kernel::delegate_capabilities` attenuation (`G_bridge ⊆ G_session`) + fail-closed `AcpPermissionGate` on `oms-frontend-acp` and `oms-tool-mcp-bridge`.

---

## 4. Kernel ↔ Runtime Refinement Boundary

Runtime crates (`oms-runtime`, `oms-security-runtime`, `oms-store`, `oms-storage-sqlite`, `oms-wasm-host`, `oms-daemon`, providers, memory, middleware, and frontends) uphold the following audited refinement obligations when driving the three verified kernels:

1. **Serialized Session Mutation Authority (`oms-runtime`)**: Each session has a single `SessionCoordinator` owning mutable `oms-kernel` state (`TurnBatch`, `FrontierScheduler`, `AuthorityLayers`, `ApprovalBinding`, `ContributionRecord`) across `TrustedStatic`, `ConfinedRpc`, and `ConfinedWasm` tool backends. Concurrent I/O executes strictly outside the reducer and feeds outcomes back serially.
2. **Exact `MayHaveDispatched` Linearization (`B1`)**:
   - Freeze prompt/memory contributions (`ContributionRecord::freeze`, including `LocalMemorySystem` and `MnemopiMemorySystem`), prepare tool calls (`prepare_call` over post-middleware SHA-256 `finalized_op_digest`), evaluate `evaluate_policy`, mint `ApprovalBinding` strictly via `TrustedApprovalChannel`, commit `DispatchCommitted` durably to SQLite WAL before I/O, revalidate live `(lease_epoch, policy_epoch, capability_epoch)` + `ApprovalBinding::revalidate` at the broker pre-I/O boundary, conservatively reconcile any incomplete dispatch to `OutcomeUnknown` / `DeliveryUnknown` on crash recovery without blind replay, and commit `flush_canonical_publications` + adopted receipts + retention outbox atomically under fenced CAS.
3. **Honest Streaming & Observer Redaction (`oms-security-runtime` ↔ `oms-redaction-kernel`)**:
   - `StreamingLiteralRedactor` delegates directly to `oms_redaction_kernel::{VerifiedLiteralRedactor, VerifiedMultiLiteralRedactor}`. Provider text streams, canonical blocks, and non-blocking `TrajectoryEvent` payloads emitted to `TrajectoryObserver`s (such as `ObservationalObserver`, which additionally applies deterministic 3-word OS-username masking before WebSocket egress) are scrubbed prior to leaving the runtime boundary.
4. **Honest TUF Signature Counting & Archive Pre-Validation (`oms-store` ↔ `oms-store-kernel`)**:
   - `SignedTufRole::count_valid_signatures` deduplicates signers by both `key_id` and normalized 32-byte Ed25519 public key before passing `valid_sigs` into `TufVerifierState`, preventing duplicate-key signature inflation.
   - `validate_archive_with_kernel` feeds every tar entry's raw path components, actual decompressed byte count, and `normalized_path_hash` through `oms_store_kernel::ArchiveBudget::admit_entry` *before* `openat2`-confined extraction.
