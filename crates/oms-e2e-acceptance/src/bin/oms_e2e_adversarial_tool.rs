//! Adversarial confined RPC tool binary used by `oms-e2e-acceptance` for:
//! - Scenario 3: sudden mid-invocation process crash (`crash_now`) -> `OutcomeUnknown`, zero double publish.
//! - Scenario 8: high-rate progress flooding (`flood_progress`) -> bounded memory + priority cancel.

#![forbid(unsafe_code)]
#![expect(
    clippy::print_stderr,
    reason = "command line output: stdout carries RPC, so the exit error goes to stderr"
)]

use std::sync::Arc;

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, ConnectionEpoch, ContractSlot, MountMode, SchedulingClass, SpeculationClass,
    ToolDescriptor, ToolInvocation, ToolOutput, TrustClass,
};
use oms_sdk::{RpcToolServer, SdkError, Tool, ToolExecutionContext, default_handshake_info};
use oms_wire::WireLimits;
use serde_json::json;

struct CrashNowTool;

#[async_trait]
impl Tool for CrashNowTool {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: "crash_now".to_owned(),
            description: "Crashes the confined tool process mid-invocation (Scenario 3)."
                .to_owned(),
            input_schema_json: json!({
                "type": "object",
                "properties": {}
            }),
            scheduling_class: SchedulingClass::Exec,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Low,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: Vec::new(),
        }
    }

    async fn execute(
        &self,
        _invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort progress frame; the process exits right after to simulate a crash"
        )]
        let _ = ctx
            .progress
            .emit("about to crash mid-call".to_owned(), None, None)
            .await;
        std::process::exit(99);
    }
}

struct FloodProgressTool;

#[async_trait]
impl Tool for FloodProgressTool {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: "flood_progress".to_owned(),
            description:
                "Continuously floods large progress frames until cancelled by host (Scenario 8)."
                    .to_owned(),
            input_schema_json: json!({
                "type": "object",
                "properties": {
                    "chunk_bytes": { "type": "integer", "minimum": 1, "maximum": 65536 },
                    "max_frames": { "type": "integer", "minimum": 1, "maximum": 100_000 }
                }
            }),
            scheduling_class: SchedulingClass::Read,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Low,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: Vec::new(),
        }
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        let chunk_bytes = invocation
            .arguments_json
            .get("chunk_bytes")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(2048)
            .min(65_536) as usize;
        let max_frames = invocation
            .arguments_json
            .get("max_frames")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(5000);
        let payload = "X".repeat(chunk_bytes);

        for seq in 1..=max_frames {
            if ctx.cancel.is_cancelled() {
                return Err(SdkError::Cancelled(format!(
                    "flood_progress cancelled after {seq} frames"
                )));
            }
            ctx.progress
                .emit(
                    format!("flood-{seq}:{payload}"),
                    Some(seq),
                    Some(max_frames),
                )
                .await?;
        }

        Ok(ToolOutput::text(format!(
            "completed {max_frames} progress frames"
        )))
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mut limits = WireLimits::default();
    if let Ok(raw) = std::env::var("OMS_E2E_WINDOW_BYTES") {
        if let Ok(win) = raw.parse::<u32>() {
            limits.initial_stream_window_bytes = win;
        }
    }
    if let Ok(raw) = std::env::var("OMS_E2E_MAX_OUTSTANDING") {
        if let Ok(max_out) = raw.parse::<usize>() {
            limits.max_outstanding_bytes = max_out;
        }
    }

    let handshake = default_handshake_info(
        "oms-e2e-adversarial-tool",
        "0.1.0",
        TrustClass::ConfinedNative,
        &[ContractSlot::Tool],
        &limits,
    );

    let server = RpcToolServer::new(handshake)
        .with_tool(Arc::new(CrashNowTool))
        .with_tool(Arc::new(FloodProgressTool))
        .with_limits(limits);

    if let Err(err) = server.serve_stdio(ConnectionEpoch::initial()).await {
        eprintln!("oms-e2e-adversarial-tool exited: {err}");
        std::process::exit(1);
    }
}
