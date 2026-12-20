//! [`oms_sdk::Tool`] adapter wrapping a [`WasmComponentHost`] export
//! (RFC-0001 §4.3 `ConfinedComponent`, §4.4 Slot 3).

#![forbid(unsafe_code)]

use crate::error::WasmHostError;
use crate::host::{WasmComponentHost, WasmInvocationContext, WasmToolDescriptor};
use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ContentBlock, MountMode, SchedulingClass, SpeculationClass,
    ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};

/// [`oms_sdk::Tool`] implementation backed by a `ConfinedComponent` export hosted in
/// [`WasmComponentHost`].
#[derive(Clone)]
pub struct WasmComponentTool {
    host: WasmComponentHost,
    descriptor: ToolDescriptor,
}

impl WasmComponentTool {
    /// Construct a [`WasmComponentTool`] with an explicit [`ToolDescriptor`].
    pub fn new(host: WasmComponentHost, descriptor: ToolDescriptor) -> Self {
        Self { host, descriptor }
    }

    /// Construct a [`WasmComponentTool`] from a guest-advertised [`WasmToolDescriptor`]
    /// with default-deny empty `required_capabilities`.
    ///
    /// Parses `input_schema_json` fail-closed and applies conservative security defaults
    /// (`SchedulingClass::Read`, `ApprovalSeverity::Medium`, `SpeculationClass::None`,
    /// `MountMode::TopLevel`, empty `required_capabilities`). Prefer
    /// [`Self::from_wit_descriptor_with_caps`] or [`Self::with_required_capabilities`]
    /// to declare explicit host-owned capabilities.
    pub fn from_wit_descriptor(
        host: WasmComponentHost,
        wit_desc: &WasmToolDescriptor,
    ) -> Result<Self, WasmHostError> {
        Self::from_wit_descriptor_with_caps(host, wit_desc, Vec::new())
    }

    /// Construct a [`WasmComponentTool`] from a guest-advertised [`WasmToolDescriptor`]
    /// and explicitly supplied host-owned `required_capabilities`.
    pub fn from_wit_descriptor_with_caps(
        host: WasmComponentHost,
        wit_desc: &WasmToolDescriptor,
        required_capabilities: Vec<CapabilitySpec>,
    ) -> Result<Self, WasmHostError> {
        if wit_desc.name.is_empty() {
            return Err(WasmHostError::InvalidToolDescriptor {
                tool_name: String::new(),
                reason: "tool name must not be empty".to_owned(),
            });
        }
        let input_schema_json: serde_json::Value =
            serde_json::from_str(&wit_desc.input_schema_json).map_err(|err| {
                WasmHostError::InvalidToolDescriptor {
                    tool_name: wit_desc.name.clone(),
                    reason: format!("invalid JSON schema: {err}"),
                }
            })?;
        if !input_schema_json.is_object() {
            return Err(WasmHostError::InvalidToolDescriptor {
                tool_name: wit_desc.name.clone(),
                reason: "input_schema_json must be a JSON object".to_owned(),
            });
        }

        let descriptor = ToolDescriptor {
            tool_id: wit_desc.name.clone(),
            description: wit_desc.description.clone(),
            input_schema_json,
            scheduling_class: SchedulingClass::Read,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Medium,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities,
        };

        Ok(Self { host, descriptor })
    }

    /// Override the tool's [`SchedulingClass`].
    pub fn with_scheduling_class(mut self, scheduling_class: SchedulingClass) -> Self {
        self.descriptor.scheduling_class = scheduling_class;
        self
    }

    /// Override the tool's [`ApprovalSeverity`].
    pub fn with_approval_severity(mut self, approval_severity: ApprovalSeverity) -> Self {
        self.descriptor.approval_severity = approval_severity;
        self
    }

    /// Override the tool's [`MountMode`].
    pub fn with_mount_mode(mut self, mount_mode: MountMode) -> Self {
        self.descriptor.mount_mode = mount_mode;
        self
    }

    /// Declare the tool's required host capabilities.
    pub fn with_required_capabilities(mut self, capabilities: Vec<CapabilitySpec>) -> Self {
        self.descriptor.required_capabilities = capabilities;
        self
    }

    /// Borrow the underlying [`WasmComponentHost`].
    pub fn host(&self) -> &WasmComponentHost {
        &self.host
    }
}

#[async_trait]
impl Tool for WasmComponentTool {
    fn descriptor(&self) -> ToolDescriptor {
        self.descriptor.clone()
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled(format!(
                "wasm tool '{}' cancelled before execution",
                self.descriptor.tool_id
            )));
        }

        let args_json = serde_json::to_string(&invocation.arguments_json).map_err(|err| {
            SdkError::InvalidArgument(format!("failed to serialize tool arguments: {err}"))
        })?;

        let wasm_ctx = WasmInvocationContext::from_tool_invocation(
            &invocation,
            ctx.host_caps,
            ctx.cancel,
        )
        .map_err(WasmHostError::into_sdk_error)?;

        let resp = self
            .host
            .invoke(self.descriptor.tool_id.clone(), args_json, wasm_ctx)
            .await
            .map_err(WasmHostError::into_sdk_error)?;

        let details_json = if resp.details_json.trim().is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_str(&resp.details_json).unwrap_or_else(|_| {
                serde_json::json!({
                    "raw_details": resp.details_json,
                })
            })
        };

        // Enforce RFC-0001 §3.2 non-empty content invariant for error outputs.
        let content_text = if resp.is_error && resp.content_text.is_empty() {
            "wasm tool returned error".to_owned()
        } else {
            resp.content_text
        };

        Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text { text: content_text }],
            details_json,
            is_error: resp.is_error,
            artifacts: Vec::new(),
        })
    }
}
