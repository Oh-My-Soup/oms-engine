use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::std_specs::cmp::PartialEqSpecImpl;

use crate::{
    ids::{
        BatchId, ContributionId, Digest256, EffectId, KernelError, LogicalCallId,
        LogicalCallIdAllocator, ToolId, TurnId,
    },
    invariants::KernelMachine,
};

verus! {

/// Exact RFC-0001 v5 effect lifecycle state.
#[derive(Debug, Clone, Copy)]
pub enum EffectState {
    Proposed,
    Prepared,
    Authorized,
    DispatchCommitted,
    Dispatched,
    Completed,
    Failed,
    Denied,
    Cancelled,
    OutcomeUnknown,
    Recorded,
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for EffectState {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for EffectState {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (EffectState::Proposed, EffectState::Proposed) => true,
            (EffectState::Prepared, EffectState::Prepared) => true,
            (EffectState::Authorized, EffectState::Authorized) => true,
            (EffectState::DispatchCommitted, EffectState::DispatchCommitted) => true,
            (EffectState::Dispatched, EffectState::Dispatched) => true,
            (EffectState::Completed, EffectState::Completed) => true,
            (EffectState::Failed, EffectState::Failed) => true,
            (EffectState::Denied, EffectState::Denied) => true,
            (EffectState::Cancelled, EffectState::Cancelled) => true,
            (EffectState::OutcomeUnknown, EffectState::OutcomeUnknown) => true,
            (EffectState::Recorded, EffectState::Recorded) => true,
            _ => false,
        }
    }
}

impl Eq for EffectState {}

/// Execution ownership for a tool/effect call (RFC-0001 §4.4 Slot 1).
#[derive(Debug, Clone, Copy)]
pub enum ExecutionOwner {
    /// Host-owned call executed by OMS runtime; requires a canonical terminal response.
    Host,
    /// Provider-executed call (e.g., server-side execution); does not force a synthetic host result.
    Provider,
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for ExecutionOwner {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for ExecutionOwner {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (ExecutionOwner::Host, ExecutionOwner::Host) => true,
            (ExecutionOwner::Provider, ExecutionOwner::Provider) => true,
            _ => false,
        }
    }
}

impl Eq for ExecutionOwner {}

/// Authoritative evidence regarding whether external execution began after `DispatchCommitted`.
#[derive(Debug, Clone, Copy)]
pub enum NonExecutionProof {
    /// Authoritative proof that external I/O never began (e.g., broker pre-I/O revalidation rejection).
    ProvenNotStarted,
    /// No authoritative proof of non-execution (crash, disconnect, timeout, or unverified cancel ack).
    NoNonExecutionProof,
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for NonExecutionProof {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for NonExecutionProof {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (NonExecutionProof::ProvenNotStarted, NonExecutionProof::ProvenNotStarted) => true,
            (NonExecutionProof::NoNonExecutionProof, NonExecutionProof::NoNonExecutionProof) => true,
            _ => false,
        }
    }
}

impl Eq for NonExecutionProof {}

/// Disposition for evidence/replies arriving after an effect is already `Recorded`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LateEvidenceDisposition {
    /// Logged in execution journal / diagnostics only; canonical transcript is untouched.
    JournalOnlyIgnored,
}

/// Validated non-empty error metadata attached to `Failed`, `Denied`, and `OutcomeUnknown` outcomes.
#[derive(Debug, Clone, Copy)]
pub struct ErrorPayload {
    pub error_code: u32,
    pub code_len: usize,
    pub message_len: usize,
    pub detail_digest: Digest256,
}

impl ErrorPayload {
    pub open spec fn well_formed(&self) -> bool {
        self.code_len > 0 && self.message_len > 0
    }

    /// Constructs a validated error payload, enforcing non-empty code and message lengths.
    pub fn new(
        error_code: u32,
        code_len: usize,
        message_len: usize,
        detail_digest: Digest256,
    ) -> (res: Result<Self, KernelError>)
        ensures
            (code_len == 0 || message_len == 0) ==> res == Err::<Self, KernelError>(
                KernelError::EmptyErrorPayload,
            ),
            (code_len > 0 && message_len > 0) ==> res == Ok::<Self, KernelError>(
                ErrorPayload { error_code, code_len, message_len, detail_digest },
            ),
            res.is_ok() ==> res.unwrap().well_formed(),
    {
        if code_len == 0 || message_len == 0 {
            Err(KernelError::EmptyErrorPayload)
        } else {
            Ok(ErrorPayload {
                error_code,
                code_len,
                message_len,
                detail_digest,
            })
        }
    }

    /// Constructs a validated error payload directly from byte slices.
    pub fn from_slices(
        error_code: u32,
        code: &[u8],
        message: &[u8],
        detail_digest: Digest256,
    ) -> (res: Result<Self, KernelError>)
        ensures
            (code@.len() == 0 || message@.len() == 0) ==> res == Err::<Self, KernelError>(
                KernelError::EmptyErrorPayload,
            ),
            (code@.len() > 0 && message@.len() > 0) ==> res == Ok::<Self, KernelError>(
                ErrorPayload {
                    error_code,
                    code_len: code.len(),
                    message_len: message.len(),
                    detail_digest,
                },
            ),
            res.is_ok() ==> res.unwrap().well_formed(),
    {
        Self::new(error_code, code.len(), message.len(), detail_digest)
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for ErrorPayload {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for ErrorPayload {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        self.error_code == other.error_code
            && self.code_len == other.code_len
            && self.message_len == other.message_len
            && self.detail_digest == other.detail_digest
    }
}

impl Eq for ErrorPayload {}

/// Canonical terminal outcome of an effect (adopted at most once into the Canonical Transcript).
#[derive(Debug, Clone, Copy)]
pub enum TerminalOutcome {
    Completed { result_digest: Digest256 },
    Failed { error: ErrorPayload },
    Denied { error: ErrorPayload },
    Cancelled,
    OutcomeUnknown { error: ErrorPayload },
}

impl TerminalOutcome {
    pub open spec fn well_formed(&self) -> bool {
        match *self {
            TerminalOutcome::Completed { .. } => true,
            TerminalOutcome::Cancelled => true,
            TerminalOutcome::Failed { error } => error.well_formed(),
            TerminalOutcome::Denied { error } => error.well_formed(),
            TerminalOutcome::OutcomeUnknown { error } => error.well_formed(),
        }
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for TerminalOutcome {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for TerminalOutcome {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (
                TerminalOutcome::Completed { result_digest: a },
                TerminalOutcome::Completed { result_digest: b },
            ) => a == b,
            (TerminalOutcome::Failed { error: a }, TerminalOutcome::Failed { error: b }) => a == b,
            (TerminalOutcome::Denied { error: a }, TerminalOutcome::Denied { error: b }) => a == b,
            (TerminalOutcome::Cancelled, TerminalOutcome::Cancelled) => true,
            (
                TerminalOutcome::OutcomeUnknown { error: a },
                TerminalOutcome::OutcomeUnknown { error: b },
            ) => a == b,
            _ => false,
        }
    }
}

impl Eq for TerminalOutcome {}

/// Spec predicate checking whether an `EffectState` is a pre-adoption terminal state ready for `Recorded`.
pub open spec fn is_adoptable_state(s: EffectState) -> bool {
    matches!(
        s,
        EffectState::Completed
            | EffectState::Failed
            | EffectState::Denied
            | EffectState::Cancelled
            | EffectState::OutcomeUnknown
    )
}

/// Spec predicate defining the exact allowed effect transition relation from RFC-0001 §2.2.
pub open spec fn effect_transition_allowed(from: EffectState, to: EffectState) -> bool {
    match (from, to) {
        (EffectState::Proposed, EffectState::Prepared) => true,
        (EffectState::Proposed, EffectState::Failed) => true,
        (EffectState::Prepared, EffectState::Authorized) => true,
        (EffectState::Prepared, EffectState::Denied) => true,
        (EffectState::Authorized, EffectState::DispatchCommitted) => true,
        (EffectState::Authorized, EffectState::Cancelled) => true,
        (EffectState::DispatchCommitted, EffectState::Dispatched) => true,
        (EffectState::DispatchCommitted, EffectState::Denied) => true,
        (EffectState::DispatchCommitted, EffectState::Cancelled) => true,
        (EffectState::DispatchCommitted, EffectState::OutcomeUnknown) => true,
        (EffectState::Dispatched, EffectState::Completed) => true,
        (EffectState::Dispatched, EffectState::Failed) => true,
        (EffectState::Dispatched, EffectState::Cancelled) => true,
        (EffectState::Dispatched, EffectState::OutcomeUnknown) => true,
        (EffectState::Completed, EffectState::Recorded) => true,
        (EffectState::Failed, EffectState::Recorded) => true,
        (EffectState::Denied, EffectState::Recorded) => true,
        (EffectState::Cancelled, EffectState::Recorded) => true,
        (EffectState::OutcomeUnknown, EffectState::Recorded) => true,
        _ => false,
    }
}

/// Single-call verified effect lifecycle state machine (Phase 1A first proof milestone).
#[derive(Debug, Clone, Copy)]
pub struct EffectCall {
    pub logical_call_id: LogicalCallId,
    pub effect_id: EffectId,
    pub tool_id: ToolId,
    pub finalized_op_digest: Digest256,
    pub execution_owner: ExecutionOwner,
    pub requires_response: bool,
    pub state: EffectState,
    pub outcome: Option<TerminalOutcome>,
    pub adopted_count: u8,
}

impl EffectCall {
    pub open spec fn requires_host_response_spec(&self) -> bool {
        self.execution_owner == ExecutionOwner::Host && self.requires_response
    }

    pub open spec fn well_formed(&self) -> bool {
        match self.state {
            EffectState::Proposed
            | EffectState::Prepared
            | EffectState::Authorized
            | EffectState::DispatchCommitted
            | EffectState::Dispatched => {
                self.outcome.is_none() && self.adopted_count == 0
            },
            EffectState::Completed => {
                (self.outcome matches Some(TerminalOutcome::Completed { .. }))
                    && self.adopted_count == 0
            },
            EffectState::Failed => {
                (self.outcome matches Some(TerminalOutcome::Failed { error }) && error.well_formed())
                    && self.adopted_count == 0
            },
            EffectState::Denied => {
                (self.outcome matches Some(TerminalOutcome::Denied { error }) && error.well_formed())
                    && self.adopted_count == 0
            },
            EffectState::Cancelled => {
                (self.outcome matches Some(TerminalOutcome::Cancelled))
                    && self.adopted_count == 0
            },
            EffectState::OutcomeUnknown => {
                (self.outcome matches Some(TerminalOutcome::OutcomeUnknown { error }) && error.well_formed())
                    && self.adopted_count == 0
            },
            EffectState::Recorded => {
                (self.outcome matches Some(o) && o.well_formed())
                    && self.adopted_count == 1
            },
        }
    }

    /// Creates a new effect call in `EffectState::Proposed`.
    pub fn propose(
        logical_call_id: LogicalCallId,
        effect_id: EffectId,
        tool_id: ToolId,
        op_digest: Digest256,
        execution_owner: ExecutionOwner,
        requires_response: bool,
    ) -> (res: Self)
        ensures
            res.well_formed(),
            res.state == EffectState::Proposed,
            res.logical_call_id == logical_call_id,
            res.effect_id == effect_id,
            res.tool_id == tool_id,
            res.finalized_op_digest == op_digest,
            res.execution_owner == execution_owner,
            res.requires_response == requires_response,
            res.outcome.is_none(),
            res.adopted_count == 0,
    {
        EffectCall {
            logical_call_id,
            effect_id,
            tool_id,
            finalized_op_digest: op_digest,
            execution_owner,
            requires_response,
            state: EffectState::Proposed,
            outcome: None,
            adopted_count: 0,
        }
    }

    pub fn requires_host_response(&self) -> (res: bool)
        ensures
            res == self.requires_host_response_spec(),
    {
        self.execution_owner == ExecutionOwner::Host && self.requires_response
    }

    pub fn is_ready_for_adoption(&self) -> (res: bool)
        ensures
            res == is_adoptable_state(self.state),
    {
        match self.state {
            EffectState::Completed
            | EffectState::Failed
            | EffectState::Denied
            | EffectState::Cancelled
            | EffectState::OutcomeUnknown => true,
            _ => false,
        }
    }

    /// `Proposed -> Prepared`: schema validated, immutable middleware applied, handles resolved
    /// (zero unauthorized external I/O). Updates `finalized_op_digest` to the finalized operation.
    pub fn prepare(&mut self, finalized_op_digest: Digest256) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).logical_call_id == old(self).logical_call_id,
            final(self).effect_id == old(self).effect_id,
            final(self).execution_owner == old(self).execution_owner,
            final(self).requires_response == old(self).requires_response,
            old(self).state == EffectState::Proposed ==> (
                res.is_ok()
                && final(self).state == EffectState::Prepared
                && final(self).finalized_op_digest == finalized_op_digest
                && effect_transition_allowed(old(self).state, final(self).state)
            ),
            old(self).state == EffectState::Recorded ==> (
                res == Err::<(), KernelError>(KernelError::AlreadyRecorded)
                && *final(self) == *old(self)
            ),
            (old(self).state != EffectState::Proposed && old(self).state != EffectState::Recorded) ==> (
                res == Err::<(), KernelError>(KernelError::InvalidStateTransition)
                && *final(self) == *old(self)
            ),
    {
        match self.state {
            EffectState::Proposed => {
                self.finalized_op_digest = finalized_op_digest;
                self.state = EffectState::Prepared;
                Ok(())
            },
            EffectState::Recorded => Err(KernelError::AlreadyRecorded),
            _ => Err(KernelError::InvalidStateTransition),
        }
    }

    /// `Proposed -> Failed`: decode, schema, or correlation rejection prior to preparation.
    pub fn fail_proposal(&mut self, error: ErrorPayload) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).logical_call_id == old(self).logical_call_id,
            final(self).effect_id == old(self).effect_id,
            final(self).execution_owner == old(self).execution_owner,
            final(self).requires_response == old(self).requires_response,
            old(self).state == EffectState::Recorded ==> (
                res == Err::<(), KernelError>(KernelError::AlreadyRecorded)
                && *final(self) == *old(self)
            ),
            (old(self).state == EffectState::Proposed && !error.well_formed()) ==> (
                res == Err::<(), KernelError>(KernelError::EmptyErrorPayload)
                && *final(self) == *old(self)
            ),
            (old(self).state == EffectState::Proposed && error.well_formed()) ==> (
                res.is_ok()
                && final(self).state == EffectState::Failed
                && final(self).outcome == Some(TerminalOutcome::Failed { error })
                && effect_transition_allowed(old(self).state, final(self).state)
            ),
            (old(self).state != EffectState::Proposed && old(self).state != EffectState::Recorded) ==> (
                res == Err::<(), KernelError>(KernelError::InvalidStateTransition)
                && *final(self) == *old(self)
            ),
    {
        match self.state {
            EffectState::Recorded => Err(KernelError::AlreadyRecorded),
            EffectState::Proposed => {
                if error.code_len == 0 || error.message_len == 0 {
                    Err(KernelError::EmptyErrorPayload)
                } else {
                    self.state = EffectState::Failed;
                    self.outcome = Some(TerminalOutcome::Failed { error });
                    Ok(())
                }
            },
            _ => Err(KernelError::InvalidStateTransition),
        }
    }

    /// `Prepared -> Authorized`: policy and trusted approval bound to finalized op & epochs.
    pub fn authorize(&mut self) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).logical_call_id == old(self).logical_call_id,
            final(self).effect_id == old(self).effect_id,
            final(self).execution_owner == old(self).execution_owner,
            final(self).requires_response == old(self).requires_response,
            old(self).state == EffectState::Prepared ==> (
                res.is_ok()
                && final(self).state == EffectState::Authorized
                && effect_transition_allowed(old(self).state, final(self).state)
            ),
            old(self).state == EffectState::Recorded ==> (
                res == Err::<(), KernelError>(KernelError::AlreadyRecorded)
                && *final(self) == *old(self)
            ),
            (old(self).state != EffectState::Prepared && old(self).state != EffectState::Recorded) ==> (
                res == Err::<(), KernelError>(KernelError::InvalidStateTransition)
                && *final(self) == *old(self)
            ),
    {
        match self.state {
            EffectState::Prepared => {
                self.state = EffectState::Authorized;
                Ok(())
            },
            EffectState::Recorded => Err(KernelError::AlreadyRecorded),
            _ => Err(KernelError::InvalidStateTransition),
        }
    }

    /// `Prepared -> Denied`: policy or user denial before dispatch commit.
    pub fn deny_prepared(&mut self, error: ErrorPayload) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).logical_call_id == old(self).logical_call_id,
            final(self).effect_id == old(self).effect_id,
            final(self).execution_owner == old(self).execution_owner,
            final(self).requires_response == old(self).requires_response,
            old(self).state == EffectState::Recorded ==> (
                res == Err::<(), KernelError>(KernelError::AlreadyRecorded)
                && *final(self) == *old(self)
            ),
            (old(self).state == EffectState::Prepared && !error.well_formed()) ==> (
                res == Err::<(), KernelError>(KernelError::EmptyErrorPayload)
                && *final(self) == *old(self)
            ),
            (old(self).state == EffectState::Prepared && error.well_formed()) ==> (
                res.is_ok()
                && final(self).state == EffectState::Denied
                && final(self).outcome == Some(TerminalOutcome::Denied { error })
                && effect_transition_allowed(old(self).state, final(self).state)
            ),
            (old(self).state != EffectState::Prepared && old(self).state != EffectState::Recorded) ==> (
                res == Err::<(), KernelError>(KernelError::InvalidStateTransition)
                && *final(self) == *old(self)
            ),
    {
        match self.state {
            EffectState::Recorded => Err(KernelError::AlreadyRecorded),
            EffectState::Prepared => {
                if error.code_len == 0 || error.message_len == 0 {
                    Err(KernelError::EmptyErrorPayload)
                } else {
                    self.state = EffectState::Denied;
                    self.outcome = Some(TerminalOutcome::Denied { error });
                    Ok(())
                }
            },
            _ => Err(KernelError::InvalidStateTransition),
        }
    }

    /// `Authorized -> DispatchCommitted`: durable journal commit of `MayHaveDispatched`.
    pub fn commit_dispatch(&mut self) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).logical_call_id == old(self).logical_call_id,
            final(self).effect_id == old(self).effect_id,
            final(self).execution_owner == old(self).execution_owner,
            final(self).requires_response == old(self).requires_response,
            old(self).state == EffectState::Authorized ==> (
                res.is_ok()
                && final(self).state == EffectState::DispatchCommitted
                && effect_transition_allowed(old(self).state, final(self).state)
            ),
            old(self).state == EffectState::Recorded ==> (
                res == Err::<(), KernelError>(KernelError::AlreadyRecorded)
                && *final(self) == *old(self)
            ),
            (old(self).state != EffectState::Authorized && old(self).state != EffectState::Recorded) ==> (
                res == Err::<(), KernelError>(KernelError::InvalidStateTransition)
                && *final(self) == *old(self)
            ),
    {
        match self.state {
            EffectState::Authorized => {
                self.state = EffectState::DispatchCommitted;
                Ok(())
            },
            EffectState::Recorded => Err(KernelError::AlreadyRecorded),
            _ => Err(KernelError::InvalidStateTransition),
        }
    }

    /// `Authorized -> Cancelled`: clean abort before durable dispatch commit.
    pub fn cancel_before_commit(&mut self) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).logical_call_id == old(self).logical_call_id,
            final(self).effect_id == old(self).effect_id,
            final(self).execution_owner == old(self).execution_owner,
            final(self).requires_response == old(self).requires_response,
            old(self).state == EffectState::Authorized ==> (
                res.is_ok()
                && final(self).state == EffectState::Cancelled
                && final(self).outcome == Some(TerminalOutcome::Cancelled)
                && effect_transition_allowed(old(self).state, final(self).state)
            ),
            old(self).state == EffectState::Recorded ==> (
                res == Err::<(), KernelError>(KernelError::AlreadyRecorded)
                && *final(self) == *old(self)
            ),
            (old(self).state != EffectState::Authorized && old(self).state != EffectState::Recorded) ==> (
                res == Err::<(), KernelError>(KernelError::InvalidStateTransition)
                && *final(self) == *old(self)
            ),
    {
        match self.state {
            EffectState::Authorized => {
                self.state = EffectState::Cancelled;
                self.outcome = Some(TerminalOutcome::Cancelled);
                Ok(())
            },
            EffectState::Recorded => Err(KernelError::AlreadyRecorded),
            _ => Err(KernelError::InvalidStateTransition),
        }
    }

    /// `DispatchCommitted -> Dispatched`: broker revalidates auth + `lease_epoch` and begins external I/O.
    pub fn begin_dispatch(&mut self) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).logical_call_id == old(self).logical_call_id,
            final(self).effect_id == old(self).effect_id,
            final(self).execution_owner == old(self).execution_owner,
            final(self).requires_response == old(self).requires_response,
            old(self).state == EffectState::DispatchCommitted ==> (
                res.is_ok()
                && final(self).state == EffectState::Dispatched
                && effect_transition_allowed(old(self).state, final(self).state)
            ),
            old(self).state == EffectState::Recorded ==> (
                res == Err::<(), KernelError>(KernelError::AlreadyRecorded)
                && *final(self) == *old(self)
            ),
            (old(self).state != EffectState::DispatchCommitted && old(self).state != EffectState::Recorded) ==> (
                res == Err::<(), KernelError>(KernelError::InvalidStateTransition)
                && *final(self) == *old(self)
            ),
    {
        match self.state {
            EffectState::DispatchCommitted => {
                self.state = EffectState::Dispatched;
                Ok(())
            },
            EffectState::Recorded => Err(KernelError::AlreadyRecorded),
            _ => Err(KernelError::InvalidStateTransition),
        }
    }

    /// `DispatchCommitted -> Denied` (ONLY with authoritative proof external execution never began;
    /// e.g., broker pre-I/O revalidation rejects stale `lease_epoch` or substituted handle).
    ///
    /// Without `NonExecutionProof::ProvenNotStarted`, conservatively returns `Err(MissingNonExecutionProof)`
    /// (caller must transition via `recover_uncertain` to `OutcomeUnknown`).
    pub fn reject_post_commit(
        &mut self,
        evidence: NonExecutionProof,
        error: ErrorPayload,
    ) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).logical_call_id == old(self).logical_call_id,
            final(self).effect_id == old(self).effect_id,
            final(self).execution_owner == old(self).execution_owner,
            final(self).requires_response == old(self).requires_response,
            old(self).state == EffectState::Recorded ==> (
                res == Err::<(), KernelError>(KernelError::AlreadyRecorded)
                && *final(self) == *old(self)
            ),
            (old(self).state == EffectState::DispatchCommitted
                && evidence == NonExecutionProof::NoNonExecutionProof) ==> (
                res == Err::<(), KernelError>(KernelError::MissingNonExecutionProof)
                && *final(self) == *old(self)
            ),
            (old(self).state == EffectState::DispatchCommitted
                && evidence == NonExecutionProof::ProvenNotStarted
                && !error.well_formed()) ==> (
                res == Err::<(), KernelError>(KernelError::EmptyErrorPayload)
                && *final(self) == *old(self)
            ),
            (old(self).state == EffectState::DispatchCommitted
                && evidence == NonExecutionProof::ProvenNotStarted
                && error.well_formed()) ==> (
                res.is_ok()
                && final(self).state == EffectState::Denied
                && final(self).outcome == Some(TerminalOutcome::Denied { error })
                && effect_transition_allowed(old(self).state, final(self).state)
            ),
            (old(self).state != EffectState::DispatchCommitted && old(self).state != EffectState::Recorded) ==> (
                res == Err::<(), KernelError>(KernelError::InvalidStateTransition)
                && *final(self) == *old(self)
            ),
    {
        match self.state {
            EffectState::Recorded => Err(KernelError::AlreadyRecorded),
            EffectState::DispatchCommitted => match evidence {
                NonExecutionProof::NoNonExecutionProof => Err(KernelError::MissingNonExecutionProof),
                NonExecutionProof::ProvenNotStarted => {
                    if error.code_len == 0 || error.message_len == 0 {
                        Err(KernelError::EmptyErrorPayload)
                    } else {
                        self.state = EffectState::Denied;
                        self.outcome = Some(TerminalOutcome::Denied { error });
                        Ok(())
                    }
                },
            },
            _ => Err(KernelError::InvalidStateTransition),
        }
    }

    /// Resolves cancellation from `DispatchCommitted` or `Dispatched` (`B1` rule 4):
    /// - With `NonExecutionProof::ProvenNotStarted` -> `Cancelled`.
    /// - With `NonExecutionProof::NoNonExecutionProof` -> MUST transition conservatively to `OutcomeUnknown`!
    pub fn resolve_cancel_ack(
        &mut self,
        evidence: NonExecutionProof,
        unknown_error: ErrorPayload,
    ) -> (res: Result<EffectState, KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).logical_call_id == old(self).logical_call_id,
            final(self).effect_id == old(self).effect_id,
            final(self).execution_owner == old(self).execution_owner,
            final(self).requires_response == old(self).requires_response,
            old(self).state == EffectState::Recorded ==> (
                res == Err::<EffectState, KernelError>(KernelError::AlreadyRecorded)
                && *final(self) == *old(self)
            ),
            ((old(self).state == EffectState::DispatchCommitted || old(self).state == EffectState::Dispatched)
                && evidence == NonExecutionProof::ProvenNotStarted) ==> (
                res == Ok::<EffectState, KernelError>(EffectState::Cancelled)
                && final(self).state == EffectState::Cancelled
                && final(self).outcome == Some(TerminalOutcome::Cancelled)
                && effect_transition_allowed(old(self).state, final(self).state)
            ),
            ((old(self).state == EffectState::DispatchCommitted || old(self).state == EffectState::Dispatched)
                && evidence == NonExecutionProof::NoNonExecutionProof
                && unknown_error.well_formed()) ==> (
                res == Ok::<EffectState, KernelError>(EffectState::OutcomeUnknown)
                && final(self).state == EffectState::OutcomeUnknown
                && final(self).outcome == Some(TerminalOutcome::OutcomeUnknown { error: unknown_error })
                && effect_transition_allowed(old(self).state, final(self).state)
            ),
            ((old(self).state == EffectState::DispatchCommitted || old(self).state == EffectState::Dispatched)
                && evidence == NonExecutionProof::NoNonExecutionProof
                && !unknown_error.well_formed()) ==> (
                res == Err::<EffectState, KernelError>(KernelError::EmptyErrorPayload)
                && *final(self) == *old(self)
            ),
            (old(self).state != EffectState::DispatchCommitted
                && old(self).state != EffectState::Dispatched
                && old(self).state != EffectState::Recorded) ==> (
                res == Err::<EffectState, KernelError>(KernelError::InvalidStateTransition)
                && *final(self) == *old(self)
            ),
    {
        match self.state {
            EffectState::Recorded => Err(KernelError::AlreadyRecorded),
            EffectState::DispatchCommitted | EffectState::Dispatched => match evidence {
                NonExecutionProof::ProvenNotStarted => {
                    self.state = EffectState::Cancelled;
                    self.outcome = Some(TerminalOutcome::Cancelled);
                    Ok(EffectState::Cancelled)
                },
                NonExecutionProof::NoNonExecutionProof => {
                    if unknown_error.code_len == 0 || unknown_error.message_len == 0 {
                        Err(KernelError::EmptyErrorPayload)
                    } else {
                        self.state = EffectState::OutcomeUnknown;
                        self.outcome = Some(TerminalOutcome::OutcomeUnknown {
                            error: unknown_error,
                        });
                        Ok(EffectState::OutcomeUnknown)
                    }
                },
            },
            _ => Err(KernelError::InvalidStateTransition),
        }
    }

    /// `{DispatchCommitted, Dispatched} -> OutcomeUnknown`: conservative crash/disconnect recovery
    /// from `MayHaveDispatched` or in-flight `Dispatched` without proof of non-execution.
    pub fn recover_uncertain(&mut self, error: ErrorPayload) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).logical_call_id == old(self).logical_call_id,
            final(self).effect_id == old(self).effect_id,
            final(self).execution_owner == old(self).execution_owner,
            final(self).requires_response == old(self).requires_response,
            old(self).state == EffectState::Recorded ==> (
                res == Err::<(), KernelError>(KernelError::AlreadyRecorded)
                && *final(self) == *old(self)
            ),
            ((old(self).state == EffectState::DispatchCommitted || old(self).state == EffectState::Dispatched)
                && !error.well_formed()) ==> (
                res == Err::<(), KernelError>(KernelError::EmptyErrorPayload)
                && *final(self) == *old(self)
            ),
            ((old(self).state == EffectState::DispatchCommitted || old(self).state == EffectState::Dispatched)
                && error.well_formed()) ==> (
                res.is_ok()
                && final(self).state == EffectState::OutcomeUnknown
                && final(self).outcome == Some(TerminalOutcome::OutcomeUnknown { error })
                && effect_transition_allowed(old(self).state, final(self).state)
            ),
            (old(self).state != EffectState::DispatchCommitted
                && old(self).state != EffectState::Dispatched
                && old(self).state != EffectState::Recorded) ==> (
                res == Err::<(), KernelError>(KernelError::InvalidStateTransition)
                && *final(self) == *old(self)
            ),
    {
        match self.state {
            EffectState::Recorded => Err(KernelError::AlreadyRecorded),
            EffectState::DispatchCommitted | EffectState::Dispatched => {
                if error.code_len == 0 || error.message_len == 0 {
                    Err(KernelError::EmptyErrorPayload)
                } else {
                    self.state = EffectState::OutcomeUnknown;
                    self.outcome = Some(TerminalOutcome::OutcomeUnknown { error });
                    Ok(())
                }
            },
            _ => Err(KernelError::InvalidStateTransition),
        }
    }

    /// `Dispatched -> Completed`: durably record terminal success outcome.
    pub fn complete(&mut self, result_digest: Digest256) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).logical_call_id == old(self).logical_call_id,
            final(self).effect_id == old(self).effect_id,
            final(self).execution_owner == old(self).execution_owner,
            final(self).requires_response == old(self).requires_response,
            old(self).state == EffectState::Dispatched ==> (
                res.is_ok()
                && final(self).state == EffectState::Completed
                && final(self).outcome == Some(TerminalOutcome::Completed { result_digest })
                && effect_transition_allowed(old(self).state, final(self).state)
            ),
            old(self).state == EffectState::Recorded ==> (
                res == Err::<(), KernelError>(KernelError::AlreadyRecorded)
                && *final(self) == *old(self)
            ),
            (old(self).state != EffectState::Dispatched && old(self).state != EffectState::Recorded) ==> (
                res == Err::<(), KernelError>(KernelError::InvalidStateTransition)
                && *final(self) == *old(self)
            ),
    {
        match self.state {
            EffectState::Dispatched => {
                self.state = EffectState::Completed;
                self.outcome = Some(TerminalOutcome::Completed { result_digest });
                Ok(())
            },
            EffectState::Recorded => Err(KernelError::AlreadyRecorded),
            _ => Err(KernelError::InvalidStateTransition),
        }
    }

    /// `Dispatched -> Failed`: durably record deterministic execution failure.
    pub fn fail_dispatched(&mut self, error: ErrorPayload) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).logical_call_id == old(self).logical_call_id,
            final(self).effect_id == old(self).effect_id,
            final(self).execution_owner == old(self).execution_owner,
            final(self).requires_response == old(self).requires_response,
            old(self).state == EffectState::Recorded ==> (
                res == Err::<(), KernelError>(KernelError::AlreadyRecorded)
                && *final(self) == *old(self)
            ),
            (old(self).state == EffectState::Dispatched && !error.well_formed()) ==> (
                res == Err::<(), KernelError>(KernelError::EmptyErrorPayload)
                && *final(self) == *old(self)
            ),
            (old(self).state == EffectState::Dispatched && error.well_formed()) ==> (
                res.is_ok()
                && final(self).state == EffectState::Failed
                && final(self).outcome == Some(TerminalOutcome::Failed { error })
                && effect_transition_allowed(old(self).state, final(self).state)
            ),
            (old(self).state != EffectState::Dispatched && old(self).state != EffectState::Recorded) ==> (
                res == Err::<(), KernelError>(KernelError::InvalidStateTransition)
                && *final(self) == *old(self)
            ),
    {
        match self.state {
            EffectState::Recorded => Err(KernelError::AlreadyRecorded),
            EffectState::Dispatched => {
                if error.code_len == 0 || error.message_len == 0 {
                    Err(KernelError::EmptyErrorPayload)
                } else {
                    self.state = EffectState::Failed;
                    self.outcome = Some(TerminalOutcome::Failed { error });
                    Ok(())
                }
            },
            _ => Err(KernelError::InvalidStateTransition),
        }
    }

    /// `{Completed, Failed, Denied, Cancelled, OutcomeUnknown} -> Recorded`:
    /// Atomically adopts the unique terminal outcome into the Canonical Transcript.
    ///
    /// Guarantees at-most-once adoption (`adopted_count` transitions `0 -> 1` and cannot re-adopt).
    pub fn adopt_recorded(&mut self) -> (res: Result<TerminalOutcome, KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).logical_call_id == old(self).logical_call_id,
            final(self).effect_id == old(self).effect_id,
            final(self).execution_owner == old(self).execution_owner,
            final(self).requires_response == old(self).requires_response,
            is_adoptable_state(old(self).state) ==> (
                res.is_ok()
                && final(self).state == EffectState::Recorded
                && final(self).adopted_count == 1
                && final(self).outcome == old(self).outcome
                && final(self).outcome == Some(res.unwrap())
                && res.unwrap().well_formed()
                && effect_transition_allowed(old(self).state, final(self).state)
            ),
            old(self).state == EffectState::Recorded ==> (
                res == Err::<TerminalOutcome, KernelError>(KernelError::AlreadyRecorded)
                && *final(self) == *old(self)
            ),
            (!is_adoptable_state(old(self).state) && old(self).state != EffectState::Recorded) ==> (
                res == Err::<TerminalOutcome, KernelError>(KernelError::InvalidStateTransition)
                && *final(self) == *old(self)
            ),
    {
        match self.state {
            EffectState::Completed
            | EffectState::Failed
            | EffectState::Denied
            | EffectState::Cancelled
            | EffectState::OutcomeUnknown => {
                match self.outcome {
                    Some(o) => {
                        self.state = EffectState::Recorded;
                        self.adopted_count = 1;
                        Ok(o)
                    },
                    None => Err(KernelError::InvalidStateTransition),
                }
            },
            EffectState::Recorded => Err(KernelError::AlreadyRecorded),
            _ => Err(KernelError::InvalidStateTransition),
        }
    }

    /// Handles late evidence/replies arriving after `Recorded` (journal-only diagnostic, never mutates canonical outcome).
    pub fn observe_late_evidence(
        &self,
        _late_digest: Digest256,
    ) -> (res: Result<LateEvidenceDisposition, KernelError>)
        requires
            self.well_formed(),
        ensures
            self.state == EffectState::Recorded ==> res == Ok::<LateEvidenceDisposition, KernelError>(
                LateEvidenceDisposition::JournalOnlyIgnored,
            ),
            self.state != EffectState::Recorded ==> res == Err::<LateEvidenceDisposition, KernelError>(
                KernelError::InvalidStateTransition,
            ),
    {
        if self.state == EffectState::Recorded {
            Ok(LateEvidenceDisposition::JournalOnlyIgnored)
        } else {
            Err(KernelError::InvalidStateTransition)
        }
    }
}

impl KernelMachine for EffectCall {
    open spec fn inv(&self) -> bool {
        self.well_formed()
    }
}

// ---------------------------------------------------------------------------
// Multi-Call Batch Reducer & Ordered Canonical Terminal Publication
// ---------------------------------------------------------------------------

/// Policy for validating native provider call IDs prior to batch execution (`B4`).
#[derive(Debug, Clone, Copy)]
pub enum NativeCorrelationPolicy {
    /// Provider wire protocol requires every call to carry a unique, non-missing native call ID.
    RequireUniqueNonEmpty,
    /// Documented provider-specific recovery exists; internal `LogicalCallId`s still remain unique.
    ProviderHandled,
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for NativeCorrelationPolicy {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for NativeCorrelationPolicy {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (
                NativeCorrelationPolicy::RequireUniqueNonEmpty,
                NativeCorrelationPolicy::RequireUniqueNonEmpty,
            ) => true,
            (
                NativeCorrelationPolicy::ProviderHandled,
                NativeCorrelationPolicy::ProviderHandled,
            ) => true,
            _ => false,
        }
    }
}

impl Eq for NativeCorrelationPolicy {}

/// Input proposal for one call inside a provider-emitted tool batch.
#[derive(Debug, Clone, Copy)]
pub struct CallProposal {
    pub effect_id: EffectId,
    pub tool_id: ToolId,
    pub op_digest: Digest256,
    pub execution_owner: ExecutionOwner,
    pub requires_response: bool,
    /// Native provider correlation ID hash/tag (`None` if missing on the wire).
    pub native_call_id: Option<u64>,
}

/// Canonical published outcome in the Canonical Transcript, preserving exact call order.
#[derive(Debug, Clone, Copy)]
pub struct PublishedOutcome {
    pub canonical_index: usize,
    pub logical_call_id: LogicalCallId,
    pub effect_id: EffectId,
    pub outcome: TerminalOutcome,
}

/// Spec helper: checks whether all proposals have non-missing, pairwise distinct native call IDs.
pub open spec fn native_correlation_valid_spec(proposals: Seq<CallProposal>) -> bool {
    &&& forall|i: int| 0 <= i < proposals.len() ==> (#[trigger] proposals[i]).native_call_id.is_some()
    &&& forall|i: int, j: int|
        0 <= i < j < proposals.len() ==>
            proposals[i].native_call_id != proposals[j].native_call_id
}

/// Executable validator enforcing `B4` (malformed native correlation rejection before execution).
pub fn validate_native_correlation(proposals: &[CallProposal]) -> (res: Result<(), KernelError>)
    ensures
        res.is_ok() <==> native_correlation_valid_spec(proposals@),
        res.is_err() ==> res == Err::<(), KernelError>(KernelError::MalformedNativeCorrelation),
{
    let n = proposals.len();
    let mut i: usize = 0;
    while i < n
        invariant
            0 <= i <= n,
            n == proposals@.len(),
            forall|a: int| 0 <= a < i ==> (#[trigger] proposals@[a]).native_call_id.is_some(),
            forall|a: int, b: int|
                0 <= a < i && a < b < n ==> proposals@[a].native_call_id != proposals@[b].native_call_id,
        decreases n - i,
    {
        let cur = match proposals[i].native_call_id {
            Some(v) => v,
            None => {
                assert(!(#[trigger] proposals@[i as int]).native_call_id.is_some());
                return Err(KernelError::MalformedNativeCorrelation);
            },
        };
        let mut j: usize = i + 1;
        while j < n
            invariant
                0 <= i < n,
                i + 1 <= j <= n,
                n == proposals@.len(),
                proposals@[i as int].native_call_id == Some(cur),
                forall|a: int| 0 <= a < i ==> (#[trigger] proposals@[a]).native_call_id.is_some(),
                forall|a: int, b: int|
                    0 <= a < i && a < b < n ==> proposals@[a].native_call_id != proposals@[b].native_call_id,
                forall|b: int|
                    i < b < j ==> proposals@[i as int].native_call_id != proposals@[b].native_call_id,
            decreases n - j,
        {
            match proposals[j].native_call_id {
                Some(other) => {
                    if cur == other {
                        assert(proposals@[i as int].native_call_id == proposals@[j as int].native_call_id);
                        return Err(KernelError::MalformedNativeCorrelation);
                    }
                },
                None => {
                    assert(!(#[trigger] proposals@[j as int]).native_call_id.is_some());
                    return Err(KernelError::MalformedNativeCorrelation);
                },
            }
            j = j + 1;
        }
        i = i + 1;
    }
    Ok(())
}

/// Counts host-owned calls requiring a response in `calls[0..prefix_len]`.
pub open spec fn count_host_responses_prefix(calls: Seq<EffectCall>, prefix_len: int) -> nat
    decreases prefix_len,
{
    if prefix_len <= 0 || prefix_len > calls.len() {
        0
    } else {
        let prev = count_host_responses_prefix(calls, prefix_len - 1);
        if calls[prefix_len - 1].requires_host_response_spec() {
            prev + 1
        } else {
            prev
        }
    }
}

/// Spec: both values describe the same call. State and outcome may differ.
pub open spec fn same_call_identity_spec(before: EffectCall, after: EffectCall) -> bool {
    &&& after.logical_call_id == before.logical_call_id
    &&& after.effect_id == before.effect_id
    &&& after.execution_owner == before.execution_owner
    &&& after.requires_response == before.requires_response
}

/// Spec: the call lists differ at `idx` at most, and the call there keeps its identity.
pub open spec fn only_call_changed_spec(
    before: Seq<EffectCall>,
    after: Seq<EffectCall>,
    idx: int,
) -> bool {
    &&& after.len() == before.len()
    &&& forall|i: int| 0 <= i < before.len() && i != idx ==> (#[trigger] after[i]) == before[i]
    &&& (0 <= idx < before.len() ==> same_call_identity_spec(before[idx], after[idx]))
}

/// Spec: every host-owned call at `first` or later that needs a response has a terminal outcome.
pub open spec fn host_calls_ended_from_spec(calls: Seq<EffectCall>, first: int) -> bool {
    forall|i: int|
        first <= i < calls.len() && (#[trigger] calls[i]).requires_host_response_spec() ==>
            is_adoptable_state(calls[i].state)
}

/// Multi-call batch reducer guaranteeing:
/// - Unique checked non-wrapping `LogicalCallId`s across the batch,
/// - Ordered canonical terminal publication covering EVERY accepted host-owned call requiring
///   a response (`Completed`, `Failed`, `Denied`, `Cancelled`, `OutcomeUnknown`) in exact canonical
///   order `0..n` even when completions arrive in reverse order,
/// - At-most-once terminal adoption (late replies after `Recorded` never append a second outcome),
/// - Non-empty error code/message lengths on all error outcomes.
#[derive(Clone)]
pub struct TurnBatch {
    pub batch_id: BatchId,
    pub turn_id: TurnId,
    calls: Vec<EffectCall>,
    published: Vec<PublishedOutcome>,
    next_publish_idx: usize,
}

impl TurnBatch {
    pub closed spec fn batch_id_spec(&self) -> BatchId {
        self.batch_id
    }

    pub closed spec fn turn_id_spec(&self) -> TurnId {
        self.turn_id
    }

    pub closed spec fn calls_view(&self) -> Seq<EffectCall> {
        self.calls@
    }

    pub closed spec fn published_view(&self) -> Seq<PublishedOutcome> {
        self.published@
    }

    pub closed spec fn next_publish_idx_spec(&self) -> usize {
        self.next_publish_idx
    }

    /// Inductive invariant preserved across initialization and EVERY transition of `TurnBatch`.
    pub open spec fn well_formed(&self) -> bool {
        &&& self.next_publish_idx_spec() <= self.calls_view().len()
        // 1. Every call maintains its own EffectCall invariant.
        &&& forall|i: int| 0 <= i < self.calls_view().len() ==> (#[trigger] self.calls_view()[i]).well_formed()
        // 2. Strictly increasing (hence unique) internal LogicalCallIds across the batch.
        &&& forall|i: int, j: int|
            0 <= i < j < self.calls_view().len() ==>
                self.calls_view()[i].logical_call_id.0 < self.calls_view()[j].logical_call_id.0
        // 3. Prefix partition: calls >= next_publish_idx are NEVER Recorded yet.
        &&& forall|i: int|
            self.next_publish_idx_spec() <= i < self.calls_view().len() ==>
                (#[trigger] self.calls_view()[i]).state != EffectState::Recorded
        // 4. Every host-owned call requiring response in 0..next_publish_idx IS Recorded
        //    and appears in `published`.
        &&& forall|i: int|
            0 <= i < self.next_publish_idx_spec() && (#[trigger] self.calls_view()[i]).requires_host_response_spec() ==>
                self.calls_view()[i].state == EffectState::Recorded
                && exists|k: int|
                    0 <= k < self.published_view().len()
                    && (#[trigger] self.published_view()[k]).canonical_index == i
        // 5. Published outcomes are strictly ordered by canonical_index (and LogicalCallId),
        //    bounded below next_publish_idx, match Recorded host-owned calls, and have valid outcomes.
        &&& forall|k: int| 0 <= k < self.published_view().len() ==> {
            let p = #[trigger] self.published_view()[k];
            &&& (p.canonical_index as int) < (self.next_publish_idx_spec() as int)
            &&& self.calls_view()[p.canonical_index as int].requires_host_response_spec()
            &&& self.calls_view()[p.canonical_index as int].state == EffectState::Recorded
            &&& self.calls_view()[p.canonical_index as int].logical_call_id == p.logical_call_id
            &&& self.calls_view()[p.canonical_index as int].effect_id == p.effect_id
            &&& self.calls_view()[p.canonical_index as int].outcome == Some(p.outcome)
            &&& p.outcome.well_formed()
        }
        &&& forall|k1: int, k2: int|
            0 <= k1 < k2 < self.published_view().len() ==>
                self.published_view()[k1].canonical_index < self.published_view()[k2].canonical_index
                && self.published_view()[k1].logical_call_id.0 < self.published_view()[k2].logical_call_id.0
        // 6. Exact count of published outcomes matches host-owned calls in 0..next_publish_idx.
        &&& self.published_view().len() == count_host_responses_prefix(self.calls_view(), self.next_publish_idx_spec() as int)
    }

    /// Creates a new tool batch, assigning checked unique non-wrapping `LogicalCallId`s.
    ///
    /// Under `NativeCorrelationPolicy::RequireUniqueNonEmpty`, rejects missing or duplicate
    /// native call IDs before execution (`Err(KernelError::MalformedNativeCorrelation)`).
    pub fn propose_batch(
        batch_id: BatchId,
        turn_id: TurnId,
        proposals: &[CallProposal],
        correlation_policy: NativeCorrelationPolicy,
        id_alloc: &mut LogicalCallIdAllocator,
    ) -> (res: Result<Self, KernelError>)
        requires
            old(id_alloc).well_formed(),
        ensures
            final(id_alloc).well_formed(),
            res.is_ok() ==> {
                let b = res.unwrap();
                &&& b.well_formed()
                &&& b.batch_id_spec() == batch_id
                &&& b.turn_id_spec() == turn_id
                &&& b.calls_view().len() == proposals@.len()
                &&& b.published_view().len() == 0
                &&& b.next_publish_idx_spec() == 0
                &&& (correlation_policy == NativeCorrelationPolicy::RequireUniqueNonEmpty ==>
                        native_correlation_valid_spec(proposals@))
                &&& forall|i: int| 0 <= i < proposals@.len() ==> {
                    let c = #[trigger] b.calls_view()[i];
                    &&& c.state == EffectState::Proposed
                    &&& c.effect_id == proposals@[i].effect_id
                    &&& c.tool_id == proposals@[i].tool_id
                    &&& c.finalized_op_digest == proposals@[i].op_digest
                    &&& c.execution_owner == proposals@[i].execution_owner
                    &&& c.requires_response == proposals@[i].requires_response
                }
            },
            (correlation_policy == NativeCorrelationPolicy::RequireUniqueNonEmpty
                && !native_correlation_valid_spec(proposals@)) ==>
                res == Err::<Self, KernelError>(KernelError::MalformedNativeCorrelation),
            // Valid proposals always succeed while enough IDs are left.
            ((correlation_policy == NativeCorrelationPolicy::RequireUniqueNonEmpty ==>
                    native_correlation_valid_spec(proposals@))
                && old(id_alloc).next_raw() + proposals@.len() <= u64::MAX) ==> res.is_ok(),
            ((correlation_policy == NativeCorrelationPolicy::RequireUniqueNonEmpty ==>
                    native_correlation_valid_spec(proposals@))
                && old(id_alloc).next_raw() + proposals@.len() > u64::MAX) ==>
                res == Err::<Self, KernelError>(KernelError::IdExhausted),
    {
        if correlation_policy == NativeCorrelationPolicy::RequireUniqueNonEmpty {
            match validate_native_correlation(proposals) {
                Ok(()) => {},
                Err(e) => return Err(e),
            }
        }

        let n = proposals.len();
        let mut calls: Vec<EffectCall> = Vec::new();
        let mut i: usize = 0;
        while i < n
            invariant
                0 <= i <= n,
                n == proposals@.len(),
                calls@.len() == i,
                id_alloc.well_formed(),
                id_alloc.next_raw() == old(id_alloc).next_raw() + i,
                correlation_policy == NativeCorrelationPolicy::RequireUniqueNonEmpty ==>
                    native_correlation_valid_spec(proposals@),
                forall|a: int| 0 <= a < i ==> (#[trigger] calls@[a]).well_formed(),
                forall|a: int| 0 <= a < i ==> (#[trigger] calls@[a]).state == EffectState::Proposed,
                forall|a: int| 0 <= a < i ==> (#[trigger] calls@[a]).logical_call_id.0 < id_alloc.next_raw(),
                forall|a: int, b: int|
                    0 <= a < b < i ==> calls@[a].logical_call_id.0 < calls@[b].logical_call_id.0,
                forall|a: int| 0 <= a < i ==> {
                    let c = #[trigger] calls@[a];
                    &&& c.effect_id == proposals@[a].effect_id
                    &&& c.tool_id == proposals@[a].tool_id
                    &&& c.finalized_op_digest == proposals@[a].op_digest
                    &&& c.execution_owner == proposals@[a].execution_owner
                    &&& c.requires_response == proposals@[a].requires_response
                },
            decreases n - i,
        {
            let logical_id = match id_alloc.allocate() {
                Ok(id) => id,
                Err(e) => return Err(e),
            };
            let prop = proposals[i];
            let call = EffectCall::propose(
                logical_id,
                prop.effect_id,
                prop.tool_id,
                prop.op_digest,
                prop.execution_owner,
                prop.requires_response,
            );
            calls.push(call);
            i = i + 1;
        }

        Ok(TurnBatch {
            batch_id,
            turn_id,
            calls,
            published: Vec::new(),
            next_publish_idx: 0,
        })
    }

    pub fn len(&self) -> (res: usize)
        ensures
            res == self.calls_view().len(),
    {
        self.calls.len()
    }

    pub fn is_empty(&self) -> (res: bool)
        ensures
            res == (self.calls_view().len() == 0),
    {
        self.calls.len() == 0
    }

    pub fn next_publish_idx(&self) -> (res: usize)
        ensures
            res == self.next_publish_idx_spec(),
    {
        self.next_publish_idx
    }

    pub fn is_batch_complete(&self) -> (res: bool)
        ensures
            res == (self.next_publish_idx_spec() == self.calls_view().len()),
    {
        self.next_publish_idx == self.calls.len()
    }

    pub fn calls(&self) -> (res: &[EffectCall])
        ensures
            res@ == self.calls_view(),
    {
        self.calls.as_slice()
    }

    pub fn published_outcomes(&self) -> (res: &[PublishedOutcome])
        ensures
            res@ == self.published_view(),
    {
        self.published.as_slice()
    }

    /// Helper proof lemma: updating a single unrecorded call (`idx >= next_publish_idx`) to another
    /// non-`Recorded` state without changing its identity/owner preserves `TurnBatch::well_formed()`.
    proof fn lemma_update_unrecorded_preserves_wf(
        old_calls: Seq<EffectCall>,
        new_calls: Seq<EffectCall>,
        published: Seq<PublishedOutcome>,
        next_publish_idx: usize,
        idx: int,
    )
        requires
            next_publish_idx <= old_calls.len(),
            new_calls.len() == old_calls.len(),
            0 <= idx < old_calls.len(),
            new_calls == old_calls.update(idx, new_calls[idx]),
            new_calls[idx].well_formed(),
            new_calls[idx].logical_call_id == old_calls[idx].logical_call_id,
            new_calls[idx].effect_id == old_calls[idx].effect_id,
            new_calls[idx].execution_owner == old_calls[idx].execution_owner,
            new_calls[idx].requires_response == old_calls[idx].requires_response,
            (idx >= next_publish_idx ==> new_calls[idx].state != EffectState::Recorded),
            (idx < next_publish_idx ==> !old_calls[idx].requires_host_response_spec()),
            forall|i: int| 0 <= i < old_calls.len() ==> (#[trigger] old_calls[i]).well_formed(),
            forall|i: int, j: int|
                0 <= i < j < old_calls.len() ==>
                    old_calls[i].logical_call_id.0 < old_calls[j].logical_call_id.0,
            forall|i: int|
                next_publish_idx <= i < old_calls.len() ==>
                    (#[trigger] old_calls[i]).state != EffectState::Recorded,
            forall|i: int|
                0 <= i < next_publish_idx && (#[trigger] old_calls[i]).requires_host_response_spec() ==>
                    old_calls[i].state == EffectState::Recorded
                    && exists|k: int|
                        0 <= k < published.len()
                        && (#[trigger] published[k]).canonical_index == i,
            forall|k: int| 0 <= k < published.len() ==> {
                let p = #[trigger] published[k];
                &&& (p.canonical_index as int) < (next_publish_idx as int)
                &&& old_calls[p.canonical_index as int].requires_host_response_spec()
                &&& old_calls[p.canonical_index as int].state == EffectState::Recorded
                &&& old_calls[p.canonical_index as int].logical_call_id == p.logical_call_id
                &&& old_calls[p.canonical_index as int].effect_id == p.effect_id
                &&& old_calls[p.canonical_index as int].outcome == Some(p.outcome)
                &&& p.outcome.well_formed()
            },
            published.len() == count_host_responses_prefix(old_calls, next_publish_idx as int),
        ensures
            forall|i: int| 0 <= i < new_calls.len() ==> (#[trigger] new_calls[i]).well_formed(),
            forall|i: int, j: int|
                0 <= i < j < new_calls.len() ==>
                    new_calls[i].logical_call_id.0 < new_calls[j].logical_call_id.0,
            forall|i: int|
                next_publish_idx <= i < new_calls.len() ==>
                    (#[trigger] new_calls[i]).state != EffectState::Recorded,
            forall|i: int|
                0 <= i < next_publish_idx && (#[trigger] new_calls[i]).requires_host_response_spec() ==>
                    new_calls[i].state == EffectState::Recorded
                    && exists|k: int|
                        0 <= k < published.len()
                        && (#[trigger] published[k]).canonical_index == i,
            forall|k: int| 0 <= k < published.len() ==> {
                let p = #[trigger] published[k];
                &&& (p.canonical_index as int) < (next_publish_idx as int)
                &&& new_calls[p.canonical_index as int].requires_host_response_spec()
                &&& new_calls[p.canonical_index as int].state == EffectState::Recorded
                &&& new_calls[p.canonical_index as int].logical_call_id == p.logical_call_id
                &&& new_calls[p.canonical_index as int].effect_id == p.effect_id
                &&& new_calls[p.canonical_index as int].outcome == Some(p.outcome)
                &&& p.outcome.well_formed()
            },
            published.len() == count_host_responses_prefix(new_calls, next_publish_idx as int),
    {
        Self::lemma_count_host_responses_eq(old_calls, new_calls, next_publish_idx as int);
    }

    proof fn lemma_count_host_responses_eq(
        s1: Seq<EffectCall>,
        s2: Seq<EffectCall>,
        k: int,
    )
        requires
            0 <= k <= s1.len(),
            s1.len() == s2.len(),
            forall|i: int| 0 <= i < k ==>
                s1[i].requires_host_response_spec() == s2[i].requires_host_response_spec(),
        ensures
            count_host_responses_prefix(s1, k) == count_host_responses_prefix(s2, k),
        decreases k,
    {
        if k > 0 {
            Self::lemma_count_host_responses_eq(s1, s2, k - 1);
        }
    }

    /// Transitions call `idx`: `Proposed -> Prepared`.
    pub fn prepare_call(
        &mut self,
        idx: usize,
        finalized_op_digest: Digest256,
    ) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).published_view() == old(self).published_view(),
            final(self).next_publish_idx_spec() == old(self).next_publish_idx_spec(),
            final(self).calls_view().len() == old(self).calls_view().len(),
            only_call_changed_spec(old(self).calls_view(), final(self).calls_view(), idx as int),
            idx >= old(self).calls_view().len() ==> (
                res == Err::<(), KernelError>(KernelError::CallIndexOutOfBounds)
                && final(self).calls_view() == old(self).calls_view()
            ),
            (idx < old(self).calls_view().len() && old(self).calls_view()[idx as int].state == EffectState::Recorded) ==> (
                res == Err::<(), KernelError>(KernelError::AlreadyRecorded)
                && final(self).calls_view() == old(self).calls_view()
            ),
            (idx < old(self).calls_view().len() && old(self).calls_view()[idx as int].state == EffectState::Proposed) ==> (
                res.is_ok()
                && final(self).calls_view()[idx as int].state == EffectState::Prepared
                && final(self).calls_view()[idx as int].finalized_op_digest == finalized_op_digest
            ),
    {
        if idx >= self.calls.len() {
            return Err(KernelError::CallIndexOutOfBounds);
        }
        let mut call = self.calls[idx];
        match call.prepare(finalized_op_digest) {
            Ok(()) => {
                let ghost old_calls = self.calls@;
                self.calls.set(idx, call);
                proof {
                    Self::lemma_update_unrecorded_preserves_wf(
                        old_calls,
                        self.calls@,
                        self.published@,
                        self.next_publish_idx,
                        idx as int,
                    );
                }
                Ok(())
            },
            Err(e) => Err(e),
        }
    }

    /// Transitions call `idx`: `Proposed -> Failed`.
    pub fn fail_proposal_call(
        &mut self,
        idx: usize,
        error: ErrorPayload,
    ) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).published_view() == old(self).published_view(),
            final(self).next_publish_idx_spec() == old(self).next_publish_idx_spec(),
            final(self).calls_view().len() == old(self).calls_view().len(),
            only_call_changed_spec(old(self).calls_view(), final(self).calls_view(), idx as int),
            (idx < old(self).calls_view().len() && old(self).calls_view()[idx as int].state == EffectState::Recorded) ==> (
                res == Err::<(), KernelError>(KernelError::AlreadyRecorded)
                && final(self).calls_view() == old(self).calls_view()
            ),
            (idx < old(self).calls_view().len()
                && old(self).calls_view()[idx as int].state == EffectState::Proposed
                && error.well_formed()) ==> (
                res.is_ok()
                && final(self).calls_view()[idx as int].state == EffectState::Failed
            ),
    {
        if idx >= self.calls.len() {
            return Err(KernelError::CallIndexOutOfBounds);
        }
        let mut call = self.calls[idx];
        match call.fail_proposal(error) {
            Ok(()) => {
                let ghost old_calls = self.calls@;
                self.calls.set(idx, call);
                proof {
                    Self::lemma_update_unrecorded_preserves_wf(
                        old_calls,
                        self.calls@,
                        self.published@,
                        self.next_publish_idx,
                        idx as int,
                    );
                }
                Ok(())
            },
            Err(e) => Err(e),
        }
    }

    /// Transitions call `idx`: `Prepared -> Authorized`.
    pub fn authorize_call(&mut self, idx: usize) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).published_view() == old(self).published_view(),
            final(self).next_publish_idx_spec() == old(self).next_publish_idx_spec(),
            final(self).calls_view().len() == old(self).calls_view().len(),
            only_call_changed_spec(old(self).calls_view(), final(self).calls_view(), idx as int),
            (idx < old(self).calls_view().len() && old(self).calls_view()[idx as int].state == EffectState::Recorded) ==> (
                res == Err::<(), KernelError>(KernelError::AlreadyRecorded)
                && final(self).calls_view() == old(self).calls_view()
            ),
            (idx < old(self).calls_view().len() && old(self).calls_view()[idx as int].state == EffectState::Prepared) ==> (
                res.is_ok()
                && final(self).calls_view()[idx as int].state == EffectState::Authorized
            ),
    {
        if idx >= self.calls.len() {
            return Err(KernelError::CallIndexOutOfBounds);
        }
        let mut call = self.calls[idx];
        match call.authorize() {
            Ok(()) => {
                let ghost old_calls = self.calls@;
                self.calls.set(idx, call);
                proof {
                    Self::lemma_update_unrecorded_preserves_wf(
                        old_calls,
                        self.calls@,
                        self.published@,
                        self.next_publish_idx,
                        idx as int,
                    );
                }
                Ok(())
            },
            Err(e) => Err(e),
        }
    }

    /// Transitions call `idx`: `Prepared -> Denied`.
    pub fn deny_prepared_call(
        &mut self,
        idx: usize,
        error: ErrorPayload,
    ) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).published_view() == old(self).published_view(),
            final(self).next_publish_idx_spec() == old(self).next_publish_idx_spec(),
            final(self).calls_view().len() == old(self).calls_view().len(),
            only_call_changed_spec(old(self).calls_view(), final(self).calls_view(), idx as int),
            (idx < old(self).calls_view().len() && old(self).calls_view()[idx as int].state == EffectState::Recorded) ==> (
                res == Err::<(), KernelError>(KernelError::AlreadyRecorded)
                && final(self).calls_view() == old(self).calls_view()
            ),
            (idx < old(self).calls_view().len()
                && old(self).calls_view()[idx as int].state == EffectState::Prepared
                && error.well_formed()) ==> (
                res.is_ok()
                && final(self).calls_view()[idx as int].state == EffectState::Denied
            ),
    {
        if idx >= self.calls.len() {
            return Err(KernelError::CallIndexOutOfBounds);
        }
        let mut call = self.calls[idx];
        match call.deny_prepared(error) {
            Ok(()) => {
                let ghost old_calls = self.calls@;
                self.calls.set(idx, call);
                proof {
                    Self::lemma_update_unrecorded_preserves_wf(
                        old_calls,
                        self.calls@,
                        self.published@,
                        self.next_publish_idx,
                        idx as int,
                    );
                }
                Ok(())
            },
            Err(e) => Err(e),
        }
    }

    /// Transitions call `idx`: `Authorized -> DispatchCommitted` (`MayHaveDispatched`).
    pub fn commit_dispatch_call(&mut self, idx: usize) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).published_view() == old(self).published_view(),
            final(self).next_publish_idx_spec() == old(self).next_publish_idx_spec(),
            final(self).calls_view().len() == old(self).calls_view().len(),
            only_call_changed_spec(old(self).calls_view(), final(self).calls_view(), idx as int),
            (idx < old(self).calls_view().len() && old(self).calls_view()[idx as int].state == EffectState::Recorded) ==> (
                res == Err::<(), KernelError>(KernelError::AlreadyRecorded)
                && final(self).calls_view() == old(self).calls_view()
            ),
            (idx < old(self).calls_view().len() && old(self).calls_view()[idx as int].state == EffectState::Authorized) ==> (
                res.is_ok()
                && final(self).calls_view()[idx as int].state == EffectState::DispatchCommitted
            ),
    {
        if idx >= self.calls.len() {
            return Err(KernelError::CallIndexOutOfBounds);
        }
        let mut call = self.calls[idx];
        match call.commit_dispatch() {
            Ok(()) => {
                let ghost old_calls = self.calls@;
                self.calls.set(idx, call);
                proof {
                    Self::lemma_update_unrecorded_preserves_wf(
                        old_calls,
                        self.calls@,
                        self.published@,
                        self.next_publish_idx,
                        idx as int,
                    );
                }
                Ok(())
            },
            Err(e) => Err(e),
        }
    }

    /// Transitions call `idx`: `Authorized -> Cancelled`.
    pub fn cancel_before_commit_call(&mut self, idx: usize) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).published_view() == old(self).published_view(),
            final(self).next_publish_idx_spec() == old(self).next_publish_idx_spec(),
            final(self).calls_view().len() == old(self).calls_view().len(),
            only_call_changed_spec(old(self).calls_view(), final(self).calls_view(), idx as int),
            (idx < old(self).calls_view().len() && old(self).calls_view()[idx as int].state == EffectState::Recorded) ==> (
                res == Err::<(), KernelError>(KernelError::AlreadyRecorded)
                && final(self).calls_view() == old(self).calls_view()
            ),
            (idx < old(self).calls_view().len() && old(self).calls_view()[idx as int].state == EffectState::Authorized) ==> (
                res.is_ok()
                && final(self).calls_view()[idx as int].state == EffectState::Cancelled
            ),
    {
        if idx >= self.calls.len() {
            return Err(KernelError::CallIndexOutOfBounds);
        }
        let mut call = self.calls[idx];
        match call.cancel_before_commit() {
            Ok(()) => {
                let ghost old_calls = self.calls@;
                self.calls.set(idx, call);
                proof {
                    Self::lemma_update_unrecorded_preserves_wf(
                        old_calls,
                        self.calls@,
                        self.published@,
                        self.next_publish_idx,
                        idx as int,
                    );
                }
                Ok(())
            },
            Err(e) => Err(e),
        }
    }

    /// Transitions call `idx`: `DispatchCommitted -> Dispatched`.
    pub fn begin_dispatch_call(&mut self, idx: usize) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).published_view() == old(self).published_view(),
            final(self).next_publish_idx_spec() == old(self).next_publish_idx_spec(),
            final(self).calls_view().len() == old(self).calls_view().len(),
            only_call_changed_spec(old(self).calls_view(), final(self).calls_view(), idx as int),
            (idx < old(self).calls_view().len() && old(self).calls_view()[idx as int].state == EffectState::Recorded) ==> (
                res == Err::<(), KernelError>(KernelError::AlreadyRecorded)
                && final(self).calls_view() == old(self).calls_view()
            ),
            (idx < old(self).calls_view().len() && old(self).calls_view()[idx as int].state == EffectState::DispatchCommitted) ==> (
                res.is_ok()
                && final(self).calls_view()[idx as int].state == EffectState::Dispatched
            ),
    {
        if idx >= self.calls.len() {
            return Err(KernelError::CallIndexOutOfBounds);
        }
        let mut call = self.calls[idx];
        match call.begin_dispatch() {
            Ok(()) => {
                let ghost old_calls = self.calls@;
                self.calls.set(idx, call);
                proof {
                    Self::lemma_update_unrecorded_preserves_wf(
                        old_calls,
                        self.calls@,
                        self.published@,
                        self.next_publish_idx,
                        idx as int,
                    );
                }
                Ok(())
            },
            Err(e) => Err(e),
        }
    }

    /// Transitions call `idx`: `DispatchCommitted -> Denied` upon broker pre-I/O revalidation rejection.
    pub fn reject_post_commit_call(
        &mut self,
        idx: usize,
        evidence: NonExecutionProof,
        error: ErrorPayload,
    ) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).published_view() == old(self).published_view(),
            final(self).next_publish_idx_spec() == old(self).next_publish_idx_spec(),
            final(self).calls_view().len() == old(self).calls_view().len(),
            only_call_changed_spec(old(self).calls_view(), final(self).calls_view(), idx as int),
            (idx < old(self).calls_view().len() && old(self).calls_view()[idx as int].state == EffectState::Recorded) ==> (
                res == Err::<(), KernelError>(KernelError::AlreadyRecorded)
                && final(self).calls_view() == old(self).calls_view()
            ),
            (idx < old(self).calls_view().len()
                && old(self).calls_view()[idx as int].state == EffectState::DispatchCommitted
                && evidence == NonExecutionProof::ProvenNotStarted
                && error.well_formed()) ==> (
                res.is_ok()
                && final(self).calls_view()[idx as int].state == EffectState::Denied
            ),
            (idx < old(self).calls_view().len()
                && old(self).calls_view()[idx as int].state == EffectState::DispatchCommitted
                && evidence == NonExecutionProof::NoNonExecutionProof) ==> (
                res == Err::<(), KernelError>(KernelError::MissingNonExecutionProof)
                && final(self).calls_view() == old(self).calls_view()
            ),
    {
        if idx >= self.calls.len() {
            return Err(KernelError::CallIndexOutOfBounds);
        }
        let mut call = self.calls[idx];
        match call.reject_post_commit(evidence, error) {
            Ok(()) => {
                let ghost old_calls = self.calls@;
                self.calls.set(idx, call);
                proof {
                    Self::lemma_update_unrecorded_preserves_wf(
                        old_calls,
                        self.calls@,
                        self.published@,
                        self.next_publish_idx,
                        idx as int,
                    );
                }
                Ok(())
            },
            Err(e) => Err(e),
        }
    }

    /// Transitions call `idx`: `{DispatchCommitted, Dispatched} -> Cancelled | OutcomeUnknown`.
    pub fn resolve_cancel_ack_call(
        &mut self,
        idx: usize,
        evidence: NonExecutionProof,
        unknown_error: ErrorPayload,
    ) -> (res: Result<EffectState, KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).published_view() == old(self).published_view(),
            final(self).next_publish_idx_spec() == old(self).next_publish_idx_spec(),
            final(self).calls_view().len() == old(self).calls_view().len(),
            only_call_changed_spec(old(self).calls_view(), final(self).calls_view(), idx as int),
            (idx < old(self).calls_view().len() && old(self).calls_view()[idx as int].state == EffectState::Recorded) ==> (
                res == Err::<EffectState, KernelError>(KernelError::AlreadyRecorded)
                && final(self).calls_view() == old(self).calls_view()
            ),
            idx >= old(self).calls_view().len() ==> (
                res == Err::<EffectState, KernelError>(KernelError::CallIndexOutOfBounds)
                && final(self).calls_view() == old(self).calls_view()
            ),
            (idx < old(self).calls_view().len()
                && (old(self).calls_view()[idx as int].state == EffectState::DispatchCommitted
                    || old(self).calls_view()[idx as int].state == EffectState::Dispatched)
                && evidence == NonExecutionProof::ProvenNotStarted) ==> (
                res == Ok::<EffectState, KernelError>(EffectState::Cancelled)
                && final(self).calls_view()[idx as int].state == EffectState::Cancelled
                && final(self).calls_view()[idx as int].outcome == Some(TerminalOutcome::Cancelled)
            ),
            (idx < old(self).calls_view().len()
                && (old(self).calls_view()[idx as int].state == EffectState::DispatchCommitted
                    || old(self).calls_view()[idx as int].state == EffectState::Dispatched)
                && evidence == NonExecutionProof::NoNonExecutionProof
                && unknown_error.well_formed()) ==> (
                res == Ok::<EffectState, KernelError>(EffectState::OutcomeUnknown)
                && final(self).calls_view()[idx as int].state == EffectState::OutcomeUnknown
                && final(self).calls_view()[idx as int].outcome
                    == Some(TerminalOutcome::OutcomeUnknown { error: unknown_error })
            ),
            (idx < old(self).calls_view().len()
                && (old(self).calls_view()[idx as int].state == EffectState::DispatchCommitted
                    || old(self).calls_view()[idx as int].state == EffectState::Dispatched)
                && evidence == NonExecutionProof::NoNonExecutionProof
                && !unknown_error.well_formed()) ==> (
                res == Err::<EffectState, KernelError>(KernelError::EmptyErrorPayload)
                && final(self).calls_view() == old(self).calls_view()
            ),
            (idx < old(self).calls_view().len()
                && old(self).calls_view()[idx as int].state != EffectState::DispatchCommitted
                && old(self).calls_view()[idx as int].state != EffectState::Dispatched
                && old(self).calls_view()[idx as int].state != EffectState::Recorded) ==> (
                res == Err::<EffectState, KernelError>(KernelError::InvalidStateTransition)
                && final(self).calls_view() == old(self).calls_view()
            ),
    {
        if idx >= self.calls.len() {
            return Err(KernelError::CallIndexOutOfBounds);
        }
        let mut call = self.calls[idx];
        match call.resolve_cancel_ack(evidence, unknown_error) {
            Ok(st) => {
                let ghost old_calls = self.calls@;
                self.calls.set(idx, call);
                proof {
                    Self::lemma_update_unrecorded_preserves_wf(
                        old_calls,
                        self.calls@,
                        self.published@,
                        self.next_publish_idx,
                        idx as int,
                    );
                }
                Ok(st)
            },
            Err(e) => Err(e),
        }
    }

    /// Transitions call `idx`: `{DispatchCommitted, Dispatched} -> OutcomeUnknown`.
    pub fn recover_uncertain_call(
        &mut self,
        idx: usize,
        error: ErrorPayload,
    ) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).published_view() == old(self).published_view(),
            final(self).next_publish_idx_spec() == old(self).next_publish_idx_spec(),
            final(self).calls_view().len() == old(self).calls_view().len(),
            only_call_changed_spec(old(self).calls_view(), final(self).calls_view(), idx as int),
            (idx < old(self).calls_view().len() && old(self).calls_view()[idx as int].state == EffectState::Recorded) ==> (
                res == Err::<(), KernelError>(KernelError::AlreadyRecorded)
                && final(self).calls_view() == old(self).calls_view()
            ),
            (idx < old(self).calls_view().len()
                && (old(self).calls_view()[idx as int].state == EffectState::DispatchCommitted
                    || old(self).calls_view()[idx as int].state == EffectState::Dispatched)
                && error.well_formed()) ==> (
                res.is_ok()
                && final(self).calls_view()[idx as int].state == EffectState::OutcomeUnknown
            ),
    {
        if idx >= self.calls.len() {
            return Err(KernelError::CallIndexOutOfBounds);
        }
        let mut call = self.calls[idx];
        match call.recover_uncertain(error) {
            Ok(()) => {
                let ghost old_calls = self.calls@;
                self.calls.set(idx, call);
                proof {
                    Self::lemma_update_unrecorded_preserves_wf(
                        old_calls,
                        self.calls@,
                        self.published@,
                        self.next_publish_idx,
                        idx as int,
                    );
                }
                Ok(())
            },
            Err(e) => Err(e),
        }
    }

    /// Transitions call `idx`: `Dispatched -> Completed`.
    ///
    /// Notice calls may complete in ANY order (including reverse order); canonical publication
    /// order is strictly enforced by `flush_canonical_publications`.
    pub fn complete_call(
        &mut self,
        idx: usize,
        result_digest: Digest256,
    ) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).published_view() == old(self).published_view(),
            final(self).next_publish_idx_spec() == old(self).next_publish_idx_spec(),
            final(self).calls_view().len() == old(self).calls_view().len(),
            only_call_changed_spec(old(self).calls_view(), final(self).calls_view(), idx as int),
            (idx < old(self).calls_view().len() && old(self).calls_view()[idx as int].state == EffectState::Recorded) ==> (
                res == Err::<(), KernelError>(KernelError::AlreadyRecorded)
                && final(self).calls_view() == old(self).calls_view()
            ),
            (idx < old(self).calls_view().len() && old(self).calls_view()[idx as int].state == EffectState::Dispatched) ==> (
                res.is_ok()
                && final(self).calls_view()[idx as int].state == EffectState::Completed
                && final(self).calls_view()[idx as int].outcome == Some(TerminalOutcome::Completed { result_digest })
            ),
    {
        if idx >= self.calls.len() {
            return Err(KernelError::CallIndexOutOfBounds);
        }
        let mut call = self.calls[idx];
        match call.complete(result_digest) {
            Ok(()) => {
                let ghost old_calls = self.calls@;
                self.calls.set(idx, call);
                proof {
                    Self::lemma_update_unrecorded_preserves_wf(
                        old_calls,
                        self.calls@,
                        self.published@,
                        self.next_publish_idx,
                        idx as int,
                    );
                }
                Ok(())
            },
            Err(e) => Err(e),
        }
    }

    /// Transitions call `idx`: `Dispatched -> Failed`.
    pub fn fail_dispatched_call(
        &mut self,
        idx: usize,
        error: ErrorPayload,
    ) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).published_view() == old(self).published_view(),
            final(self).next_publish_idx_spec() == old(self).next_publish_idx_spec(),
            final(self).calls_view().len() == old(self).calls_view().len(),
            only_call_changed_spec(old(self).calls_view(), final(self).calls_view(), idx as int),
            (idx < old(self).calls_view().len() && old(self).calls_view()[idx as int].state == EffectState::Recorded) ==> (
                res == Err::<(), KernelError>(KernelError::AlreadyRecorded)
                && final(self).calls_view() == old(self).calls_view()
            ),
            (idx < old(self).calls_view().len()
                && old(self).calls_view()[idx as int].state == EffectState::Dispatched
                && error.well_formed()) ==> (
                res.is_ok()
                && final(self).calls_view()[idx as int].state == EffectState::Failed
            ),
    {
        if idx >= self.calls.len() {
            return Err(KernelError::CallIndexOutOfBounds);
        }
        let mut call = self.calls[idx];
        match call.fail_dispatched(error) {
            Ok(()) => {
                let ghost old_calls = self.calls@;
                self.calls.set(idx, call);
                proof {
                    Self::lemma_update_unrecorded_preserves_wf(
                        old_calls,
                        self.calls@,
                        self.published@,
                        self.next_publish_idx,
                        idx as int,
                    );
                }
                Ok(())
            },
            Err(e) => Err(e),
        }
    }

    proof fn lemma_flush_skip_provider_preserves_wf(
        calls: Seq<EffectCall>,
        published: Seq<PublishedOutcome>,
        idx: usize,
    )
        requires
            (idx as int) < calls.len(),
            !calls[idx as int].requires_host_response_spec(),
            forall|i: int| 0 <= i < calls.len() ==> (#[trigger] calls[i]).well_formed(),
            forall|i: int, j: int|
                0 <= i < j < calls.len() ==>
                    calls[i].logical_call_id.0 < calls[j].logical_call_id.0,
            forall|i: int|
                idx <= i < calls.len() ==> (#[trigger] calls[i]).state != EffectState::Recorded,
            forall|i: int|
                0 <= i < idx && (#[trigger] calls[i]).requires_host_response_spec() ==>
                    calls[i].state == EffectState::Recorded
                    && exists|k: int|
                        0 <= k < published.len()
                        && (#[trigger] published[k]).canonical_index == i,
            forall|k: int| 0 <= k < published.len() ==> {
                let p = #[trigger] published[k];
                &&& (p.canonical_index as int) < (idx as int)
                &&& calls[p.canonical_index as int].requires_host_response_spec()
                &&& calls[p.canonical_index as int].state == EffectState::Recorded
                &&& calls[p.canonical_index as int].logical_call_id == p.logical_call_id
                &&& calls[p.canonical_index as int].effect_id == p.effect_id
                &&& calls[p.canonical_index as int].outcome == Some(p.outcome)
                &&& p.outcome.well_formed()
            },
            forall|k1: int, k2: int|
                0 <= k1 < k2 < published.len() ==>
                    published[k1].canonical_index < published[k2].canonical_index
                    && published[k1].logical_call_id.0 < published[k2].logical_call_id.0,
            published.len() == count_host_responses_prefix(calls, idx as int),
        ensures
            ((idx + 1) as int) <= calls.len(),
            forall|i: int|
                (idx + 1) <= i < calls.len() ==> (#[trigger] calls[i]).state != EffectState::Recorded,
            forall|i: int|
                0 <= i < (idx + 1) && (#[trigger] calls[i]).requires_host_response_spec() ==>
                    calls[i].state == EffectState::Recorded
                    && exists|k: int|
                        0 <= k < published.len()
                        && (#[trigger] published[k]).canonical_index == i,
            forall|k: int| 0 <= k < published.len() ==> {
                let p = #[trigger] published[k];
                &&& (p.canonical_index as int) < ((idx + 1) as int)
                &&& calls[p.canonical_index as int].requires_host_response_spec()
                &&& calls[p.canonical_index as int].state == EffectState::Recorded
                &&& calls[p.canonical_index as int].logical_call_id == p.logical_call_id
                &&& calls[p.canonical_index as int].effect_id == p.effect_id
                &&& calls[p.canonical_index as int].outcome == Some(p.outcome)
                &&& p.outcome.well_formed()
            },
            published.len() == count_host_responses_prefix(calls, (idx + 1) as int),
    {
        assert(count_host_responses_prefix(calls, (idx + 1) as int)
            == count_host_responses_prefix(calls, idx as int));
    }

    proof fn lemma_flush_adopt_host_preserves_wf(
        old_calls: Seq<EffectCall>,
        new_calls: Seq<EffectCall>,
        old_pub: Seq<PublishedOutcome>,
        new_pub: Seq<PublishedOutcome>,
        idx: usize,
        pub_item: PublishedOutcome,
    )
        requires
            (idx as int) < old_calls.len(),
            new_calls.len() == old_calls.len(),
            new_calls == old_calls.update(idx as int, new_calls[idx as int]),
            new_pub == old_pub.push(pub_item),
            old_calls[idx as int].requires_host_response_spec(),
            new_calls[idx as int].well_formed(),
            new_calls[idx as int].state == EffectState::Recorded,
            new_calls[idx as int].logical_call_id == old_calls[idx as int].logical_call_id,
            new_calls[idx as int].effect_id == old_calls[idx as int].effect_id,
            new_calls[idx as int].execution_owner == old_calls[idx as int].execution_owner,
            new_calls[idx as int].requires_response == old_calls[idx as int].requires_response,
            pub_item.canonical_index == idx,
            pub_item.logical_call_id == new_calls[idx as int].logical_call_id,
            pub_item.effect_id == new_calls[idx as int].effect_id,
            new_calls[idx as int].outcome == Some(pub_item.outcome),
            pub_item.outcome.well_formed(),
            forall|i: int| 0 <= i < old_calls.len() ==> (#[trigger] old_calls[i]).well_formed(),
            forall|i: int, j: int|
                0 <= i < j < old_calls.len() ==>
                    old_calls[i].logical_call_id.0 < old_calls[j].logical_call_id.0,
            forall|i: int|
                idx <= i < old_calls.len() ==> (#[trigger] old_calls[i]).state != EffectState::Recorded,
            forall|i: int|
                0 <= i < idx && (#[trigger] old_calls[i]).requires_host_response_spec() ==>
                    old_calls[i].state == EffectState::Recorded
                    && exists|k: int|
                        0 <= k < old_pub.len()
                        && (#[trigger] old_pub[k]).canonical_index == i,
            forall|k: int| 0 <= k < old_pub.len() ==> {
                let p = #[trigger] old_pub[k];
                &&& (p.canonical_index as int) < (idx as int)
                &&& old_calls[p.canonical_index as int].requires_host_response_spec()
                &&& old_calls[p.canonical_index as int].state == EffectState::Recorded
                &&& old_calls[p.canonical_index as int].logical_call_id == p.logical_call_id
                &&& old_calls[p.canonical_index as int].effect_id == p.effect_id
                &&& old_calls[p.canonical_index as int].outcome == Some(p.outcome)
                &&& p.outcome.well_formed()
            },
            forall|k1: int, k2: int|
                0 <= k1 < k2 < old_pub.len() ==>
                    old_pub[k1].canonical_index < old_pub[k2].canonical_index
                    && old_pub[k1].logical_call_id.0 < old_pub[k2].logical_call_id.0,
            old_pub.len() == count_host_responses_prefix(old_calls, idx as int),
        ensures
            ((idx + 1) as int) <= new_calls.len(),
            forall|i: int| 0 <= i < new_calls.len() ==> (#[trigger] new_calls[i]).well_formed(),
            forall|i: int, j: int|
                0 <= i < j < new_calls.len() ==>
                    new_calls[i].logical_call_id.0 < new_calls[j].logical_call_id.0,
            forall|i: int|
                (idx + 1) <= i < new_calls.len() ==> (#[trigger] new_calls[i]).state != EffectState::Recorded,
            forall|i: int|
                0 <= i < (idx + 1) && (#[trigger] new_calls[i]).requires_host_response_spec() ==>
                    new_calls[i].state == EffectState::Recorded
                    && exists|k: int|
                        0 <= k < new_pub.len()
                        && (#[trigger] new_pub[k]).canonical_index == i,
            forall|k: int| 0 <= k < new_pub.len() ==> {
                let p = #[trigger] new_pub[k];
                &&& (p.canonical_index as int) < ((idx + 1) as int)
                &&& new_calls[p.canonical_index as int].requires_host_response_spec()
                &&& new_calls[p.canonical_index as int].state == EffectState::Recorded
                &&& new_calls[p.canonical_index as int].logical_call_id == p.logical_call_id
                &&& new_calls[p.canonical_index as int].effect_id == p.effect_id
                &&& new_calls[p.canonical_index as int].outcome == Some(p.outcome)
                &&& p.outcome.well_formed()
            },
            forall|k1: int, k2: int|
                0 <= k1 < k2 < new_pub.len() ==>
                    new_pub[k1].canonical_index < new_pub[k2].canonical_index
                    && new_pub[k1].logical_call_id.0 < new_pub[k2].logical_call_id.0,
            new_pub.len() == count_host_responses_prefix(new_calls, (idx + 1) as int),
    {
        Self::lemma_count_host_responses_eq(old_calls, new_calls, idx as int);
        assert(new_calls[idx as int].requires_host_response_spec());
        assert(count_host_responses_prefix(new_calls, (idx + 1) as int)
            == count_host_responses_prefix(new_calls, idx as int) + 1);
        assert forall|i: int|
            0 <= i < (idx + 1) && (#[trigger] new_calls[i]).requires_host_response_spec()
            implies new_calls[i].state == EffectState::Recorded
                && exists|k: int|
                    0 <= k < new_pub.len()
                    && (#[trigger] new_pub[k]).canonical_index == i
        by {
            if i == idx as int {
                let k = old_pub.len() as int;
                assert(0 <= k < new_pub.len());
                assert(new_pub[k] == pub_item);
                assert(new_pub[k].canonical_index == idx);
            } else {
                assert(old_calls[i] == new_calls[i]);
                let k = choose|k: int|
                    0 <= k < old_pub.len()
                    && (#[trigger] old_pub[k]).canonical_index == i;
                assert(new_pub[k] == old_pub[k]);
            }
        };
        assert forall|k: int| 0 <= k < new_pub.len() implies {
            let p = #[trigger] new_pub[k];
            &&& (p.canonical_index as int) < ((idx + 1) as int)
            &&& new_calls[p.canonical_index as int].requires_host_response_spec()
            &&& new_calls[p.canonical_index as int].state == EffectState::Recorded
            &&& new_calls[p.canonical_index as int].logical_call_id == p.logical_call_id
            &&& new_calls[p.canonical_index as int].effect_id == p.effect_id
            &&& new_calls[p.canonical_index as int].outcome == Some(p.outcome)
            &&& p.outcome.well_formed()
        } by {
            if k < old_pub.len() {
                assert(new_pub[k] == old_pub[k]);
                let ci = old_pub[k].canonical_index as int;
                assert(ci < idx as int);
                assert(new_calls[ci] == old_calls[ci]);
            } else {
                assert(k == old_pub.len());
                assert(new_pub[k] == pub_item);
            }
        };
        assert forall|k1: int, k2: int|
            0 <= k1 < k2 < new_pub.len() implies
                new_pub[k1].canonical_index < new_pub[k2].canonical_index
                && new_pub[k1].logical_call_id.0 < new_pub[k2].logical_call_id.0
        by {
            if k2 < old_pub.len() {
                assert(new_pub[k1] == old_pub[k1]);
                assert(new_pub[k2] == old_pub[k2]);
            } else {
                assert(k2 == old_pub.len());
                assert(new_pub[k1] == old_pub[k1]);
                assert(new_pub[k2] == pub_item);
                let c1 = old_pub[k1].canonical_index as int;
                assert(c1 < idx as int);
                assert(old_calls[c1].logical_call_id.0 < old_calls[idx as int].logical_call_id.0);
            }
        };
    }

    /// Advances `next_publish_idx` by at most 1 canonical position.
    ///
    /// Returns:
    /// - `None` if `next_publish_idx == calls.len()` or the call at `next_publish_idx` is still in-flight.
    /// - `Some(false)` if a provider-owned call was skipped without emitting a synthetic host result.
    /// - `Some(true)` if a host-owned call was atomically adopted into `published` (`Recorded`).
    fn flush_one_canonical_step(&mut self) -> (res: Option<bool>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).calls_view().len() == old(self).calls_view().len(),
            forall|k: int| 0 <= k < old(self).published_view().len() ==>
                final(self).published_view()[k] == old(self).published_view()[k],
            forall|i: int| final(self).next_publish_idx_spec() <= i < final(self).calls_view().len() ==>
                (#[trigger] final(self).calls_view()[i]) == old(self).calls_view()[i],
            forall|i: int| 0 <= i < final(self).calls_view().len() ==>
                same_call_identity_spec(old(self).calls_view()[i], #[trigger] final(self).calls_view()[i])
                && final(self).calls_view()[i].outcome == old(self).calls_view()[i].outcome,
            res == Some(false) ==>
                !old(self).calls_view()[old(self).next_publish_idx_spec() as int].requires_host_response_spec(),
            res == Some(true) ==>
                is_adoptable_state(old(self).calls_view()[old(self).next_publish_idx_spec() as int].state),
            match res {
                None => {
                    &&& final(self).next_publish_idx_spec() == old(self).next_publish_idx_spec()
                    &&& final(self).published_view() == old(self).published_view()
                    &&& (final(self).next_publish_idx_spec() < final(self).calls_view().len() ==> (
                        final(self).calls_view()[final(self).next_publish_idx_spec() as int].requires_host_response_spec()
                        && !is_adoptable_state(final(self).calls_view()[final(self).next_publish_idx_spec() as int].state)
                    ))
                },
                Some(false) => {
                    &&& old(self).next_publish_idx_spec() < old(self).calls_view().len()
                    &&& final(self).next_publish_idx_spec() == old(self).next_publish_idx_spec() + 1
                    &&& final(self).published_view() == old(self).published_view()
                },
                Some(true) => {
                    &&& old(self).next_publish_idx_spec() < old(self).calls_view().len()
                    &&& final(self).next_publish_idx_spec() == old(self).next_publish_idx_spec() + 1
                    &&& final(self).published_view().len() == old(self).published_view().len() + 1
                },
            },
    {
        if self.next_publish_idx >= self.calls.len() {
            return None;
        }
        let idx = self.next_publish_idx;
        let mut call = self.calls[idx];
        if !call.requires_host_response() {
            proof {
                Self::lemma_flush_skip_provider_preserves_wf(self.calls@, self.published@, idx);
            }
            self.next_publish_idx = idx + 1;
            Some(false)
        } else if call.is_ready_for_adoption() {
            match call.adopt_recorded() {
                Ok(outcome) => {
                    let pub_item = PublishedOutcome {
                        canonical_index: idx,
                        logical_call_id: call.logical_call_id,
                        effect_id: call.effect_id,
                        outcome,
                    };
                    let ghost old_calls = self.calls@;
                    let ghost old_pub = self.published@;
                    self.calls.set(idx, call);
                    self.published.push(pub_item);
                    self.next_publish_idx = idx + 1;
                    proof {
                        Self::lemma_flush_adopt_host_preserves_wf(
                            old_calls,
                            self.calls@,
                            old_pub,
                            self.published@,
                            idx,
                            pub_item,
                        );
                    }
                    Some(true)
                },
                Err(_) => None,
            }
        } else {
            None
        }
    }

    /// Flushes all contiguous ready terminal calls starting at `next_publish_idx` into `published`
    /// in strict canonical call order `0..n`.
    ///
    /// - Host-owned calls requiring a response MUST be in `{Completed, Failed, Denied, Cancelled, OutcomeUnknown}`
    ///   and transition atomically to `Recorded`, appending exactly one `PublishedOutcome`.
    /// - Provider-owned calls (`!requires_host_response()`) are skipped without emitting synthetic host results.
    /// - Any later call that finished out of order is held back until all earlier host-owned calls finish.
    pub fn flush_canonical_publications(&mut self) -> (flushed: usize)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).calls_view().len() == old(self).calls_view().len(),
            final(self).next_publish_idx_spec() >= old(self).next_publish_idx_spec(),
            final(self).published_view().len() == old(self).published_view().len() + flushed,
            // Previously published canonical entries are immutable (append-only prefix).
            forall|k: int| 0 <= k < old(self).published_view().len() ==>
                final(self).published_view()[k] == old(self).published_view()[k],
            // Flushing stops only at batch end or at an in-flight host-owned call.
            final(self).next_publish_idx_spec() < final(self).calls_view().len() ==> (
                final(self).calls_view()[final(self).next_publish_idx_spec() as int].requires_host_response_spec()
                && !is_adoptable_state(final(self).calls_view()[final(self).next_publish_idx_spec() as int].state)
            ),
            // Calls that are held back do not change.
            forall|i: int| final(self).next_publish_idx_spec() <= i < final(self).calls_view().len() ==>
                (#[trigger] final(self).calls_view()[i]) == old(self).calls_view()[i],
            // Adoption changes neither the identity nor the outcome of a call.
            forall|i: int| 0 <= i < final(self).calls_view().len() ==>
                same_call_identity_spec(old(self).calls_view()[i], #[trigger] final(self).calls_view()[i])
                && final(self).calls_view()[i].outcome == old(self).calls_view()[i].outcome,
            // Flushing never passes a host-owned call that was still in flight.
            forall|i: int|
                old(self).next_publish_idx_spec() <= i < final(self).next_publish_idx_spec()
                    && (#[trigger] old(self).calls_view()[i]).requires_host_response_spec() ==>
                    is_adoptable_state(old(self).calls_view()[i].state),
            // Once every host-owned call has ended, in any order, the whole batch is published.
            host_calls_ended_from_spec(old(self).calls_view(), old(self).next_publish_idx_spec() as int) ==>
                final(self).next_publish_idx_spec() == final(self).calls_view().len(),
    {
        let mut flushed: usize = 0;
        let ghost orig_pub = self.published@;
        let ghost orig_next = self.next_publish_idx;
        let ghost orig_calls = self.calls@;
        let _total_calls = self.calls.len();

        loop
            invariant
                self.well_formed(),
                self.calls@.len() == _total_calls,
                _total_calls == old(self).calls@.len(),
                self.next_publish_idx >= orig_next,
                self.next_publish_idx <= _total_calls,
                self.published@.len() == orig_pub.len() + flushed,
                flushed <= self.next_publish_idx - orig_next,
                forall|k: int| 0 <= k < orig_pub.len() ==> self.published@[k] == orig_pub[k],
                orig_calls.len() == _total_calls,
                forall|i: int| self.next_publish_idx <= i < _total_calls ==>
                    (#[trigger] self.calls@[i]) == orig_calls[i],
                forall|i: int| 0 <= i < _total_calls ==>
                    same_call_identity_spec(orig_calls[i], #[trigger] self.calls@[i])
                    && self.calls@[i].outcome == orig_calls[i].outcome,
                forall|i: int|
                    orig_next <= i < self.next_publish_idx
                        && (#[trigger] orig_calls[i]).requires_host_response_spec() ==>
                        is_adoptable_state(orig_calls[i].state),
            ensures
                self.next_publish_idx < self.calls@.len() ==> (
                    self.calls@[self.next_publish_idx as int].requires_host_response_spec()
                    && !is_adoptable_state(self.calls@[self.next_publish_idx as int].state)
                ),
            decreases _total_calls - self.next_publish_idx,
        {
            proof {
                let next = self.next_publish_idx as int;
                if next < _total_calls {
                    assert(self.calls@[next] == orig_calls[next]);
                }
            }
            match self.flush_one_canonical_step() {
                Some(true) => {
                    flushed = flushed + 1;
                },
                Some(false) => {},
                None => {
                    break;
                },
            }
        }
        proof {
            let next = self.next_publish_idx as int;
            if next < _total_calls {
                assert(self.calls@[next] == orig_calls[next]);
            }
        }
        flushed
    }
}

impl KernelMachine for TurnBatch {
    open spec fn inv(&self) -> bool {
        self.well_formed()
    }
}

// ---------------------------------------------------------------------------
// Prompt/Memory Contribution Lifecycle (RFC-0001 §2.2 rule 6 & §4.4 Slot 2)
// ---------------------------------------------------------------------------

/// Lifecycle of a frozen prompt/memory `InjectionReceipt`.
#[derive(Debug, Clone, Copy)]
pub enum ContributionState {
    /// Rendered and hashed prior to dispatch; `delivered_at` is `None`.
    Frozen,
    /// Bound to a `MayHaveDispatched` provider request; `delivered_at` MUST remain `None`.
    Submitted,
    /// Provider response confirmed delivery; `delivered_at` is `Some(_)`.
    Acknowledged,
    /// Committed atomically with completed exchange into Canonical Transcript; `delivered_at` is `Some(_)`.
    CanonicallyAdopted,
    /// Proven post-commit non-execution (`DispatchCommitted -> Denied/Cancelled`); `delivered_at` is `None`.
    NotDelivered,
    /// Crash/disconnect/timeout prior to acknowledgment without proof of non-execution; `delivered_at` is `None`.
    DeliveryUnknown,
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for ContributionState {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for ContributionState {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (ContributionState::Frozen, ContributionState::Frozen) => true,
            (ContributionState::Submitted, ContributionState::Submitted) => true,
            (ContributionState::Acknowledged, ContributionState::Acknowledged) => true,
            (ContributionState::CanonicallyAdopted, ContributionState::CanonicallyAdopted) => true,
            (ContributionState::NotDelivered, ContributionState::NotDelivered) => true,
            (ContributionState::DeliveryUnknown, ContributionState::DeliveryUnknown) => true,
            _ => false,
        }
    }
}

impl Eq for ContributionState {}

/// Verified contribution delivery record proving:
/// - `delivered_at.is_some()` holds IF AND ONLY IF state is `Acknowledged` or `CanonicallyAdopted`
///   (NEVER inferred from `Submitted` / `MayHaveDispatched`),
/// - `frozen_content_digest` stays immutable across all transitions independently of delivery evidence.
#[derive(Debug, Clone, Copy)]
pub struct ContributionRecord {
    pub id: ContributionId,
    pub frozen_content_digest: Digest256,
    pub state: ContributionState,
    pub bound_effect_id: Option<EffectId>,
    pub delivered_at: Option<u64>,
}

impl ContributionRecord {
    pub open spec fn well_formed(&self) -> bool {
        &&& (self.delivered_at.is_some() <==> (
            self.state == ContributionState::Acknowledged
            || self.state == ContributionState::CanonicallyAdopted
        ))
        &&& (self.bound_effect_id.is_none() <==> self.state == ContributionState::Frozen)
    }

    /// Freezes a rendered contribution digest before dispatch (`delivered_at` is `None`).
    pub fn freeze(id: ContributionId, frozen_content_digest: Digest256) -> (res: Self)
        ensures
            res.well_formed(),
            res.id == id,
            res.frozen_content_digest == frozen_content_digest,
            res.state == ContributionState::Frozen,
            res.bound_effect_id.is_none(),
            res.delivered_at.is_none(),
    {
        ContributionRecord {
            id,
            frozen_content_digest,
            state: ContributionState::Frozen,
            bound_effect_id: None,
            delivered_at: None,
        }
    }

    /// `Frozen -> Submitted`: binds the frozen contribution to a `MayHaveDispatched` provider request.
    ///
    /// Crucially, `delivered_at` MUST stay `None` (never inferred from `MayHaveDispatched`).
    pub fn submit(&mut self, effect_id: EffectId) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).id == old(self).id,
            final(self).frozen_content_digest == old(self).frozen_content_digest,
            old(self).state == ContributionState::Frozen ==> (
                res.is_ok()
                && final(self).state == ContributionState::Submitted
                && final(self).bound_effect_id == Some(effect_id)
                && final(self).delivered_at.is_none()
            ),
            old(self).state != ContributionState::Frozen ==> (
                res == Err::<(), KernelError>(KernelError::InvalidStateTransition)
                && *final(self) == *old(self)
            ),
    {
        if self.state == ContributionState::Frozen {
            self.state = ContributionState::Submitted;
            self.bound_effect_id = Some(effect_id);
            Ok(())
        } else {
            Err(KernelError::InvalidStateTransition)
        }
    }

    /// `Submitted -> Acknowledged`: provider response confirmed delivery; populates `delivered_at`.
    pub fn acknowledge(&mut self, delivered_at_ms: u64) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).id == old(self).id,
            final(self).frozen_content_digest == old(self).frozen_content_digest,
            old(self).state == ContributionState::Submitted ==> (
                res.is_ok()
                && final(self).state == ContributionState::Acknowledged
                && final(self).delivered_at == Some(delivered_at_ms)
                && final(self).bound_effect_id == old(self).bound_effect_id
            ),
            old(self).state != ContributionState::Submitted ==> (
                res == Err::<(), KernelError>(KernelError::InvalidStateTransition)
                && *final(self) == *old(self)
            ),
    {
        if self.state == ContributionState::Submitted {
            self.state = ContributionState::Acknowledged;
            self.delivered_at = Some(delivered_at_ms);
            Ok(())
        } else {
            Err(KernelError::InvalidStateTransition)
        }
    }

    /// `Acknowledged -> CanonicallyAdopted`: atomically adopted with the completed exchange.
    pub fn adopt_canonically(&mut self) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).id == old(self).id,
            final(self).frozen_content_digest == old(self).frozen_content_digest,
            old(self).state == ContributionState::Acknowledged ==> (
                res.is_ok()
                && final(self).state == ContributionState::CanonicallyAdopted
                && final(self).delivered_at == old(self).delivered_at
                && final(self).delivered_at.is_some()
            ),
            old(self).state != ContributionState::Acknowledged ==> (
                res == Err::<(), KernelError>(KernelError::InvalidStateTransition)
                && *final(self) == *old(self)
            ),
    {
        if self.state == ContributionState::Acknowledged {
            self.state = ContributionState::CanonicallyAdopted;
            Ok(())
        } else {
            Err(KernelError::InvalidStateTransition)
        }
    }

    /// `Submitted -> {NotDelivered | DeliveryUnknown}`:
    /// - `ProvenNotStarted` -> `NotDelivered` (`delivered_at` remains `None`).
    /// - `NoNonExecutionProof` -> `DeliveryUnknown` (`delivered_at` remains `None`).
    pub fn resolve_non_delivery(
        &mut self,
        evidence: NonExecutionProof,
    ) -> (res: Result<ContributionState, KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).id == old(self).id,
            final(self).frozen_content_digest == old(self).frozen_content_digest,
            (old(self).state == ContributionState::Submitted
                && evidence == NonExecutionProof::ProvenNotStarted) ==> (
                res == Ok::<ContributionState, KernelError>(ContributionState::NotDelivered)
                && final(self).state == ContributionState::NotDelivered
                && final(self).delivered_at.is_none()
            ),
            (old(self).state == ContributionState::Submitted
                && evidence == NonExecutionProof::NoNonExecutionProof) ==> (
                res == Ok::<ContributionState, KernelError>(ContributionState::DeliveryUnknown)
                && final(self).state == ContributionState::DeliveryUnknown
                && final(self).delivered_at.is_none()
            ),
            old(self).state != ContributionState::Submitted ==> (
                res == Err::<ContributionState, KernelError>(KernelError::InvalidStateTransition)
                && *final(self) == *old(self)
            ),
    {
        if self.state == ContributionState::Submitted {
            match evidence {
                NonExecutionProof::ProvenNotStarted => {
                    self.state = ContributionState::NotDelivered;
                    Ok(ContributionState::NotDelivered)
                },
                NonExecutionProof::NoNonExecutionProof => {
                    self.state = ContributionState::DeliveryUnknown;
                    Ok(ContributionState::DeliveryUnknown)
                },
            }
        } else {
            Err(KernelError::InvalidStateTransition)
        }
    }

    /// `Submitted -> DeliveryUnknown`: crash/disconnect/timeout prior to acknowledgment.
    pub fn mark_delivery_unknown(&mut self) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).id == old(self).id,
            final(self).frozen_content_digest == old(self).frozen_content_digest,
            old(self).state == ContributionState::Submitted ==> (
                res.is_ok()
                && final(self).state == ContributionState::DeliveryUnknown
                && final(self).delivered_at.is_none()
            ),
            old(self).state != ContributionState::Submitted ==> (
                res == Err::<(), KernelError>(KernelError::InvalidStateTransition)
                && *final(self) == *old(self)
            ),
    {
        match self.resolve_non_delivery(NonExecutionProof::NoNonExecutionProof) {
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        }
    }
}

impl KernelMachine for ContributionRecord {
    open spec fn inv(&self) -> bool {
        self.well_formed()
    }
}

} // verus!
