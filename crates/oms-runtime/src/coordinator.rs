//! Single serialized mutation authority (`SessionCoordinator`) orchestrating the
//! Verus-verified `oms-kernel` reducer, durable SQLite WAL storage, deterministic
//! `PromptPlanner`, streaming secret redactor, and concurrent tool execution
//! (RFC-0001 §§2–4, §7 Phases 1B–1E, Scenarios 1–15).

mod approval;
mod approval_prompt;
mod builder;
mod checkpoints;
mod compaction;
mod contribution_blobs;
mod contributions;
mod daemon_lease;
mod events;
mod late_evidence;
mod memory_erasure;
mod provider_admission;
mod provider_call;
mod provider_stream;
mod reconcile;
mod recovery;
mod redaction;
mod request_plan;
mod retention;
mod retry_fallback;
mod run_contributions;
mod session;
mod session_approvals;
mod session_changes;
mod session_notes;
mod side_question;
mod speculative_compaction;
mod tool_batch;
mod turn;
mod turn_adoption;
mod turn_recovery;

pub use approval::{ApprovalPolicyConfig, AutoApproveTrustedChannel, DenyAllApprovalChannel};
pub use builder::{
    DEFAULT_EVENT_CHANNEL_CAPACITY, PreToolIoHook, SessionCoordinatorBuilder,
    SessionCoordinatorConfig,
};
pub use checkpoints::{CheckpointRecord, RewindResult};
pub use compaction::{
    CompactionPolicyConfig, CompactionRequest, CompactionResult, CompactionSummarizer,
    CompactionSummaryOutput, CompactionSummaryRequest, DEFAULT_AUTO_COMPACTION_THRESHOLD_RATIO,
    DEFAULT_COMPACTION_RESERVE_TOKENS, DEFAULT_COMPACTION_SUMMARY_TIMEOUT,
    HandoffCompactionContext, HandoffCompactionDecision, HandoffCompactionHook,
    LocalHandoffSummarizer, ProviderCompactionStrategy, ProviderCompactionSummarizer,
    ProviderSummaryDispatch, SummaryTokenBudget, is_context_overflow_error,
};
pub use contribution_blobs::{ContributionBlobLoader, InMemoryBlobLoader};
pub use daemon_lease::DEFAULT_DAEMON_LEASE_TTL_MS;
pub use events::ObserverLosses;
pub use memory_erasure::erase_memory_scope;
pub use recovery::{RecoveredEffect, RecoveryReport, StaleMoveForkOrigin};
pub use request_plan::seal_envelope;
pub use retry_fallback::{
    FallbackTarget, MAX_FALLBACK_TARGETS, RetryFallbackChain, is_fallback_eligible_provider_error,
    is_retryable_provider_error,
};
pub use session::{ActiveRunHandle, SessionCoordinator, UserMessageState};
pub use session_approvals::{
    MAX_CAPABILITY_FINGERPRINT_LEN, MAX_REMEMBERED_SESSION_APPROVALS, SessionApprovalMemory,
    compute_capability_fingerprint,
};
pub use session_notes::SessionNotesStore;
pub use speculative_compaction::{
    DEFAULT_WARM_PREFIX_IDLE_MS, IdleCompactionGate, SpeculativeCompactionHandle, SpeculativeFence,
};
pub use turn::TurnSummary;
pub use turn_recovery::{
    DEFAULT_EMPTY_STOP_NUDGE, DEFAULT_STREAM_STALL_NUDGE, DEFAULT_THINKING_LOOP_NUDGE,
    MAX_TURN_RECOVERY_RETRIES, TurnRecoveryPolicy, TurnRecoveryTrigger,
};
