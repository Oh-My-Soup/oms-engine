//! Single serialized mutation authority (`SessionCoordinator`) orchestrating the
//! Verus-verified `oms-kernel` reducer, durable SQLite WAL storage, deterministic
//! `PromptPlanner`, streaming secret redactor, and concurrent tool execution
//! (RFC-0001 §§2–4, §7 Phases 1B–1E, Scenarios 1–15).

mod approval;
mod approval_prompt;
mod builder;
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
mod run_contributions;
mod session;
mod side_question;
mod tool_batch;
mod turn;

pub use approval::{
    ApprovalPolicyConfig, AutoApproveTrustedChannel, DenyAllApprovalChannel, mint_kernel_approval,
    revalidate_approval_for_args,
};
pub use builder::{
    DEFAULT_EVENT_CHANNEL_CAPACITY, DEFAULT_MAX_TURN_STEPS, DEFAULT_PROMPT_BUDGET_BYTES,
    PreToolIoHook, SessionCoordinatorBuilder, SessionCoordinatorConfig, static_module_digest,
};
pub use compaction::CompactionResult;
pub use contribution_blobs::{ContributionBlobLoader, InMemoryBlobLoader};
pub use events::ObserverLosses;
pub use memory_erasure::erase_memory_scope;
pub use recovery::{RecoveredEffect, RecoveryReport};
pub use session::{ActiveRunHandle, SessionCoordinator, UserMessageState};
pub use turn::TurnSummary;
