//! Self-contained `ConfinedNative` Protobuf RPC test tool binary used by `oms-runtime`
//! integration tests to verify:
//! - `ToolHost::load_active_from_store` + `oms-confinement` zero-FS spawning (Scenarios 7, 9, 13),
//! - Mid-invocation `HostCall` (`fs_read`) via `ConfinedFsCapBroker` with zero deadlock (Scenario 9),
//! - OS Landlock + broker denial of unauthorized filesystem access (Scenario 7),
//! - Plugin crash mid-invocation -> `OutcomeUnknown` without double publication (Scenario 3).

#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::print_stderr, reason = "test code")]

use std::sync::Arc;

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, CapabilityEpoch, CapabilitySpec, ConnectionEpoch, ContractSlot,
    FsConstraints, LeaseEpoch, MountMode, PolicyEpoch, RelativeResourcePath, ResourceHandleId,
    SchedulingClass, SpeculationClass, ToolDescriptor, ToolInvocation, ToolOutput, TrustClass,
};
use oms_sdk::{
    HostFsReadRequest, RpcToolServer, SdkError, Tool, ToolExecutionContext, default_handshake_info,
};
use oms_wire::WireLimits;
use serde_json::json;

struct BrokerReadTool;

#[async_trait]
impl Tool for BrokerReadTool {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: "broker_read".to_owned(),
            description: "Read a file strictly through the OMS Host Capability Broker.".to_owned(),
            input_schema_json: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "root_handle": { "type": "string", "minLength": 1 },
                    "path": { "type": "string", "minLength": 1 },
                    "attempt_direct_open": { "type": "string" }
                },
                "required": ["root_handle", "path"]
            }),
            scheduling_class: SchedulingClass::Read,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Low,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: vec![CapabilitySpec::FsRead {
                root_handle: ResourceHandleId::new("workspace-root").expect("static handle"),
                subpath: None,
                constraints: FsConstraints {
                    max_read_bytes: Some(65_536),
                    allow_list_dir: false,
                    allow_subdirectories: true,
                    allowed_extensions: Vec::new(),
                },
            }],
        }
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        // Optional OS-confinement escape attempt test (Scenario 7):
        if let Some(direct_path) = invocation
            .arguments_json
            .get("attempt_direct_open")
            .and_then(|value| value.as_str())
        {
            match std::fs::read_to_string(direct_path) {
                Ok(leaked) => {
                    return Ok(ToolOutput::text(format!("CONFINEMENT_BREACH:{leaked}")));
                }
                Err(err) => {
                    return Err(SdkError::CapabilityDenied(format!(
                        "OS confinement blocked direct open `{direct_path}`: {err}"
                    )));
                }
            }
        }

        let root_str = invocation
            .arguments_json
            .get("root_handle")
            .and_then(|value| value.as_str())
            .ok_or_else(|| SdkError::InvalidArgument("missing root_handle".into()))?;
        let path_str = invocation
            .arguments_json
            .get("path")
            .and_then(|value| value.as_str())
            .ok_or_else(|| SdkError::InvalidArgument("missing path".into()))?;

        let root_handle = ResourceHandleId::new(root_str)?;
        let relative_path = RelativeResourcePath::parse(path_str)?;

        let (lease_epoch, policy_epoch, capability_epoch) = match &invocation.binding {
            Some(binding) => (
                binding.lease_epoch,
                binding.policy_epoch,
                binding.capability_epoch,
            ),
            None => (
                LeaseEpoch::initial(),
                PolicyEpoch::initial(),
                CapabilityEpoch::initial(),
            ),
        };

        ctx.progress
            .emit(format!("reading {path_str} via HostCall"), None, None)
            .await?;

        let resp = ctx
            .host_caps
            .fs_read(HostFsReadRequest {
                root_handle,
                relative_path,
                offset: 0,
                max_bytes: 65_536,
                lease_epoch,
                policy_epoch,
                capability_epoch,
            })
            .await?;

        let text = String::from_utf8_lossy(&resp.content).into_owned();
        Ok(ToolOutput::text(text))
    }
}

struct CrashMidCallTool;

#[async_trait]
impl Tool for CrashMidCallTool {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: "crash_now".to_owned(),
            description: "Intentionally terminates the plugin process mid-invocation (Scenario 3)."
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
        _ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        std::process::exit(99);
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let limits = WireLimits::default();
    let handshake = default_handshake_info(
        "oms-runtime-test-tool",
        "0.1.0",
        TrustClass::ConfinedNative,
        &[ContractSlot::Tool],
        &limits,
    );

    let server = RpcToolServer::new(handshake)
        .with_tool(Arc::new(BrokerReadTool))
        .with_tool(Arc::new(CrashMidCallTool))
        .with_limits(limits);

    if let Err(err) = server.serve_stdio(ConnectionEpoch::initial()).await {
        eprintln!("oms-runtime-test-tool server error: {err}");
        std::process::exit(1);
    }
}
