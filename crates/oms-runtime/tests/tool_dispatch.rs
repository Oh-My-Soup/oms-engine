//! How tool calls are authorized, dispatched and recorded (RFC-0001 §2.2, §4.2, §4.3).

#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::let_underscore_must_use,
    clippy::panic,
    clippy::unwrap_used,
    reason = "test code"
)]

#[path = "tool_dispatch/confined_modules.rs"]
mod confined_modules;
#[path = "tool_dispatch/in_process_tools.rs"]
mod in_process_tools;

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalDecision, ApprovalRequest, BranchId, ContentBlock, EngineId, ExecutionOwner,
    JournalEntry, LogicalCallId, ProjectionConstraints, ProviderCallId, ProviderEvent,
    ProviderFinishReason, ProviderRequestPlan, ProviderTurnResult, SessionId, TokenUsage,
    ToolCallSpec, ToolOutcome,
};
use oms_runtime::{SessionCoordinator, SessionCoordinatorBuilder, SessionCoordinatorConfig};
use oms_sdk::{Provider, SdkError, SessionStore, TrustedApprovalChannel};
use oms_storage_sqlite::SqliteSessionStore;
use serde_json::Value;
use tokio::sync::mpsc;

const SESSION: SessionId = SessionId::new(1);

/// Answers every request with the next scripted turn.
struct ScriptedProvider {
    turns: Mutex<VecDeque<ProviderTurnResult>>,
}

#[async_trait]
impl Provider for ScriptedProvider {
    fn provider_id(&self) -> &'static str {
        "scripted-test-provider"
    }

    async fn projection_constraints(
        &self,
        _plan: &ProviderRequestPlan,
    ) -> Result<ProjectionConstraints, SdkError> {
        Ok(ProjectionConstraints::default())
    }

    async fn stream_turn(
        &self,
        _plan: ProviderRequestPlan,
        _event_tx: mpsc::Sender<ProviderEvent>,
    ) -> Result<ProviderTurnResult, SdkError> {
        self.turns
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| SdkError::Internal("scripted provider ran out of turns".to_owned()))
    }
}

/// Records every approval request and answers all of them the same way.
struct RecordingChannel {
    approve: bool,
    requests: Mutex<Vec<ApprovalRequest>>,
}

impl RecordingChannel {
    fn new(approve: bool) -> Arc<Self> {
        Arc::new(Self {
            approve,
            requests: Mutex::new(Vec::new()),
        })
    }

    fn requests(&self) -> Vec<ApprovalRequest> {
        self.requests.lock().unwrap().clone()
    }
}

#[async_trait]
impl TrustedApprovalChannel for RecordingChannel {
    async fn request_approval(&self, req: ApprovalRequest) -> Result<ApprovalDecision, SdkError> {
        self.requests.lock().unwrap().push(req.clone());
        Ok(if self.approve {
            ApprovalDecision::ApprovedOnce {
                binding: req.binding,
                decided_at_unix_ms: 1,
            }
        } else {
            ApprovalDecision::Denied {
                reason: "the user said no".to_owned(),
                hard_denial: false,
                decided_at_unix_ms: 1,
            }
        })
    }
}

fn turn(tool_calls: Vec<ToolCallSpec>) -> ProviderTurnResult {
    ProviderTurnResult {
        response_id: None,
        finish_reason: if tool_calls.is_empty() {
            ProviderFinishReason::Stop
        } else {
            ProviderFinishReason::ToolCalls
        },
        assistant_content: if tool_calls.is_empty() {
            vec![ContentBlock::Text {
                text: "done".to_owned(),
            }]
        } else {
            tool_calls
                .iter()
                .cloned()
                .map(ContentBlock::ToolCall)
                .collect()
        },
        tool_calls,
        usage: TokenUsage::default(),
        replay_attachments: Vec::new(),
        continuation: None,
    }
}

fn config() -> SessionCoordinatorConfig {
    SessionCoordinatorConfig::new(EngineId::new(1), SESSION, BranchId::new(1), "test-model")
}

fn session(
    store: &SqliteSessionStore,
    batches: Vec<Vec<(&str, Value)>>,
) -> SessionCoordinatorBuilder {
    configured_session(config(), store, batches)
}

/// A session whose model makes the given batches of `(tool, arguments)` calls, one batch per user
/// turn.
fn configured_session(
    config: SessionCoordinatorConfig,
    store: &SqliteSessionStore,
    batches: Vec<Vec<(&str, Value)>>,
) -> SessionCoordinatorBuilder {
    let mut turns = VecDeque::new();
    for (batch_idx, batch) in batches.into_iter().enumerate() {
        let calls = batch
            .into_iter()
            .enumerate()
            .map(|(call_idx, (tool_name, arguments_json))| ToolCallSpec {
                logical_call_id: LogicalCallId::new(1),
                provider_call_id: Some(
                    ProviderCallId::new(format!("call_{batch_idx}_{call_idx}")).unwrap(),
                ),
                provider_item_id: None,
                execution_owner: ExecutionOwner::Host,
                tool_name: tool_name.to_owned(),
                arguments_json,
            })
            .collect();
        turns.push_back(turn(calls));
        turns.push_back(turn(Vec::new()));
    }
    SessionCoordinator::builder(
        config,
        store.clone(),
        Arc::new(ScriptedProvider {
            turns: Mutex::new(turns),
        }),
    )
}

/// Run one user turn and return the outcomes of its calls.
async fn outcomes(coordinator: &mut SessionCoordinator) -> Vec<ToolOutcome> {
    coordinator
        .run_turn("go")
        .await
        .unwrap()
        .tool_results
        .into_iter()
        .map(|result| result.outcome)
        .collect()
}

/// The names of the tools whose terminal outcome is in the journal, in the order it was written.
async fn journaled_ends(store: &SqliteSessionStore) -> Vec<String> {
    let journal: Vec<JournalEntry> = store.load_journal(SESSION).await.unwrap();
    journal
        .iter()
        .filter(|entry| entry.payload_json["kind"] == "tool_terminal")
        .map(|entry| entry.payload_json["tool_name"].as_str().unwrap().to_owned())
        .collect()
}

fn denial(outcome: &ToolOutcome) -> &str {
    match outcome {
        ToolOutcome::Denied { reason, .. } => reason,
        other => panic!("expected Denied, got {other:?}"),
    }
}
