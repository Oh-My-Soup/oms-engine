//! `oms-runtime` — Durable async runtime orchestrator, audited `oms-kernel` refinement
//! bridge, and confined RPC tool supervisor for OMS v2 (RFC-0001 v5 §§2–4, §7 Phases 1B–1E).
//!
//! # Architectural Guarantees
//! - `#![forbid(unsafe_code)]`
//! - **Verified Kernel Execution**: Every state transition, tool-call batch ordering,
//!   scheduling barrier, capability admission, delegation non-amplification check,
//!   TOCTOU-free `ApprovalBinding` revalidation, and contribution delivery lifecycle
//!   executes directly on the Verus-verified `oms-kernel` reducer.
//! - **Durable `MayHaveDispatched` Linearization**: Freezes prompt plans and rendered
//!   contributions, stores them with `DispatchCommitted` in SQLite WAL before external I/O,
//!   reconciles crashed pending dispatches conservatively to `OutcomeUnknown` without blind
//!   replay, adopts journaled provider responses on recovery, and commits canonical exchanges +
//!   terminal journal + retention outbox + adopted receipts + replay attachments atomically.
//! - **Confined RPC Tool Supervision**: Verifies installed store artifacts & context-bound
//!   local grants prior to spawning, enforces zero-FS fail-closed Linux confinement
//!   (`oms-confinement`) with strict authorization-domain isolation (`B5`), and mediates
//!   all host filesystem/network I/O through dispatch-time revalidating capability brokers.
//! - **Bounded-Literal Streaming Redaction**: Pipes user prompts, provider streaming deltas,
//!   final text, tool arguments and tool results through
//!   [`oms_security_runtime::StreamingLiteralRedactor`] so secrets, including chunk-split ones,
//!   never leak on public event streams, transcripts, the journal or approval prompts. A tool
//!   still runs with the original arguments, and the operation digest covers those.

#![forbid(unsafe_code)]

pub mod coordinator;
pub mod error;
pub mod kernel_bridge;
pub mod receipt_contributions;
mod replay_payloads;
pub mod tool_host;
pub mod xdev;

pub use coordinator::{
    ActiveRunHandle, ApprovalPolicyConfig, AutoApproveTrustedChannel, CheckpointRecord,
    CompactionPolicyConfig, CompactionRequest, CompactionResult, CompactionSummarizer,
    CompactionSummaryOutput, CompactionSummaryRequest, ContributionBlobLoader,
    DEFAULT_AUTO_COMPACTION_THRESHOLD_RATIO, DEFAULT_COMPACTION_RESERVE_TOKENS,
    DEFAULT_COMPACTION_SUMMARY_TIMEOUT, DEFAULT_DAEMON_LEASE_TTL_MS, DEFAULT_EMPTY_STOP_NUDGE,
    DEFAULT_EVENT_CHANNEL_CAPACITY, DEFAULT_STREAM_STALL_NUDGE, DEFAULT_THINKING_LOOP_NUDGE,
    DEFAULT_WARM_PREFIX_IDLE_MS, DenyAllApprovalChannel, FallbackTarget, HandoffCompactionContext,
    HandoffCompactionDecision, HandoffCompactionHook, IdleCompactionGate, InMemoryBlobLoader,
    LocalHandoffSummarizer, MAX_CAPABILITY_FINGERPRINT_LEN, MAX_FALLBACK_TARGETS,
    MAX_REMEMBERED_SESSION_APPROVALS, MAX_TURN_RECOVERY_RETRIES, ObserverLosses, PreToolIoHook,
    ProviderCompactionStrategy, ProviderCompactionSummarizer, ProviderSummaryDispatch,
    RecoveredEffect, RecoveryReport, RetryFallbackChain, RewindResult, SessionApprovalMemory,
    SessionCoordinator, SessionCoordinatorBuilder, SessionCoordinatorConfig, SessionNotesStore,
    SpeculativeCompactionHandle, SpeculativeFence, StaleMoveForkOrigin, SummaryTokenBudget,
    TurnRecoveryPolicy, TurnRecoveryTrigger, TurnSummary, UserMessageState,
    compute_capability_fingerprint, erase_memory_scope, is_context_overflow_error,
    is_fallback_eligible_provider_error, is_retryable_provider_error, seal_envelope,
};
pub use error::{CrashFaultPoint, RuntimeError};
pub use kernel_bridge::{
    approval_context_from_binding, canonical_json_bytes, canonical_native_call_id,
    canonical_op_content_digest, canonical_op_digest, canonical_resource_id,
    canonical_resource_id_for_invocation, canonical_tool_id, capability_set_from_spec,
    capability_sets_from_specs, checked_error_payload, content_digest_from_json,
    delegate_subagent_authority, delegate_subagent_layers, delegate_subagent_strict_attenuate,
    digest256_from_artifact_digest, digest256_from_bytes, digest256_from_content_digest,
    from_kernel_contribution_state, from_kernel_effect_state, from_kernel_logical_call_id,
    non_empty_error_payload, readonly_workspace_authority_layers, sha256_bytes, to_kernel_batch_id,
    to_kernel_branch_id, to_kernel_capability_epoch, to_kernel_effect_id,
    to_kernel_execution_owner, to_kernel_lease_epoch, to_kernel_policy_epoch,
    to_kernel_scheduling_class, to_kernel_session_id, to_kernel_turn_id,
    unbounded_authority_layers, validate_json_schema,
};
pub use oms_wasm_host::{WasmComponentConfig, WasmComponentHost, WasmComponentTool, WasmHostError};
pub use receipt_contributions::SqliteContributionResolver;
pub use replay_payloads::SqliteReplayPayloadStore;
pub use tool_host::{
    ConfinedRpcToolHandle, LoadedStoreModule, ModuleGrant, RegisteredTool, ToolBackend, ToolHost,
    ToolRegistry,
};
pub use xdev::{
    LazyToolCatalog, LazyToolEntry, MAX_LAZY_CATALOG_ENTRIES, MAX_LAZY_SUMMARY_BYTES,
    MAX_XDEV_SEGMENT_BYTES, MAX_XDEV_URI_BYTES, MountMode, ResolvedLazyTool, XDEV_SCHEME_PREFIX,
    XdevDispatchOutcome, XdevDispatcher, XdevError, XdevUri, resolve_lazy_tool,
};
