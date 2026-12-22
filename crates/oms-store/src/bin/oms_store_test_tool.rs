//! Self-contained `ConfinedNative` Protobuf RPC test tool binary used by `oms-store`
//! integration tests to exercise Step 7 confined zero-capability handshakes (R18, R22).

#![forbid(unsafe_code)]
#![allow(clippy::print_stderr, reason = "test code")]

use std::sync::Arc;

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ConnectionEpoch, ContractSlot, MountMode, ResourceHandleId,
    SchedulingClass, SpeculationClass, ToolDescriptor, ToolInvocation, ToolOutput, TrustClass,
};
use oms_sdk::{RpcToolServer, SdkError, Tool, ToolExecutionContext, default_handshake_info};
use oms_wire::WireLimits;
use serde_json::json;

struct StoreEchoTool {
    required_capabilities: Vec<CapabilitySpec>,
}

/// Whether the entrypoint has this name. A module cannot read files during the install check, so
/// the name selects the behavior.
fn is_named(name: &str) -> bool {
    std::env::args()
        .next()
        .is_some_and(|path| path.ends_with(name))
}

/// Capabilities that the tool claims to need.
fn claimed_capabilities() -> Vec<CapabilitySpec> {
    if !is_named("greedy-tool") {
        return Vec::new();
    }
    ResourceHandleId::new("workspace-root")
        .map(|root_handle| CapabilitySpec::FsWrite {
            root_handle,
            subpath: None,
            max_write_bytes: None,
        })
        .into_iter()
        .collect()
}

#[async_trait]
impl Tool for StoreEchoTool {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: "store_echo".to_owned(),
            description: "Deterministic zero-FS echo tool for oms-store confined handshake tests"
                .to_owned(),
            input_schema_json: json!({
                "type": "object",
                "properties": {
                    "message": { "type": "string" }
                },
                "required": ["message"]
            }),
            scheduling_class: SchedulingClass::Read,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Low,
            speculation_class: SpeculationClass::Pure,
            mount_mode: MountMode::TopLevel,
            required_capabilities: self.required_capabilities.clone(),
        }
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        _ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        let msg = invocation
            .arguments_json
            .get("message")
            .and_then(|value| value.as_str())
            .unwrap_or("");
        Ok(ToolOutput::text(format!("echo:{msg}")))
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    if is_named("chatty-tool") {
        // Far more than a pipe holds.
        eprintln!("{}", "log line\n".repeat(64 * 1024));
    }
    if is_named("failing-tool") {
        eprintln!("\x1b[31mcannot start: no license\x1b[0m");
        std::process::exit(1);
    }

    let limits = WireLimits::default();
    let handshake = default_handshake_info(
        "oms-store-test-tool",
        "0.1.0",
        TrustClass::ConfinedNative,
        &[ContractSlot::Tool],
        &limits,
    );

    let server = RpcToolServer::new(handshake)
        .with_tool(Arc::new(StoreEchoTool {
            required_capabilities: claimed_capabilities(),
        }))
        .with_limits(limits);

    if let Err(err) = server.serve_stdio(ConnectionEpoch::initial()).await {
        eprintln!("oms-store-test-tool server error: {err}");
        std::process::exit(1);
    }
}
