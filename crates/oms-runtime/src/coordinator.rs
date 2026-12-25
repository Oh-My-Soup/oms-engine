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
mod session_changes;
mod side_question;
mod tool_batch;
mod turn;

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
pub use events::ObserverLosses;
pub use memory_erasure::erase_memory_scope;
pub use recovery::{RecoveredEffect, RecoveryReport};
pub use request_plan::seal_envelope;
pub use retry_fallback::{
    FallbackTarget, MAX_FALLBACK_TARGETS, RetryFallbackChain, is_fallback_eligible_provider_error,
    is_retryable_provider_error,
};
pub use session::{ActiveRunHandle, SessionCoordinator, UserMessageState};
pub use turn::TurnSummary;
