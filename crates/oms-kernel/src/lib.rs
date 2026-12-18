#![forbid(unsafe_code)]

pub mod authority;
pub mod ids;
pub mod invariants;
pub mod proof;
pub mod queue;
pub mod retry;
pub mod schedule;
pub mod session;
pub mod turn;

pub use authority::{
    ApprovalBinding, ApprovalChannel, ApprovalContext, ApprovalMode, AuthorityLayers, CapFlags,
    CapabilitySet, DenyReason, InternalEvent, PolicyDecision, PolicyEvalInput, PublicEvent,
    PublicEventKind, ResourceScope, admit_capability, delegate_capabilities,
    delegate_strict_attenuate, evaluate_policy, project_public_event,
    project_unprivileged_public_event,
};
pub use ids::{
    AttemptId, AttemptIdAllocator, BatchId, BatchIdAllocator, BranchId, BranchIdAllocator,
    CandidateId, CandidateIdAllocator, CapabilityEpoch, CapabilityEpochAllocator, CheckedIdCounter,
    ConnectionEpoch, ConnectionEpochAllocator, ContributionId, ContributionIdAllocator, Digest256,
    EffectId, EffectIdAllocator, EngineId, EngineIdAllocator, InvocationId, InvocationIdAllocator,
    KernelError, LeaseEpoch, LeaseEpochAllocator, LogicalCallId, LogicalCallIdAllocator,
    ModuleInstanceId, ModuleInstanceIdAllocator, PolicyEpoch, PolicyEpochAllocator, QueueItemId,
    QueueItemIdAllocator, ResourceId, ResourceIdAllocator, Revision, RevisionAllocator, RunId,
    RunIdAllocator, SecretHandleId, SecretHandleIdAllocator, SessionId, SessionIdAllocator, ToolId,
    ToolIdAllocator, TurnId, TurnIdAllocator, WriterId, WriterIdAllocator,
};
pub use invariants::KernelMachine;
pub use queue::{ContinuationStatus, QueueItem, QueueItemState, QueueKind, SteeringQueue};
pub use retry::{RetryController, RetryStatus};
pub use schedule::{
    FrontierScheduler, OpStatus, ProgressClassification, ScheduledOp, SchedulingClass,
    effect_waits_for_exec,
};
pub use session::{
    ArenaEntry, CompactionPlan, EntryKind, FencedWriteGuard, LeaseState, MoveState, SessionArena,
    check_fenced_cas, plan_compaction,
};
pub use turn::{
    CallProposal, ContributionRecord, ContributionState, EffectCall, EffectState, ErrorPayload,
    ExecutionOwner, LateEvidenceDisposition, NativeCorrelationPolicy, NonExecutionProof,
    PublishedOutcome, TerminalOutcome, TurnBatch, validate_native_correlation,
};
