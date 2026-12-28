//! Registered tools and the backends that run them.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use oms_contracts::{
    ArtifactDigest, AuthorizationDomain, CapabilitySpec, ConflictFootprint, ToolDescriptor,
    TrustClass,
};
use oms_sdk::{SdkError, Tool};
use oms_security_runtime::LiveEpochFence;
use oms_store::HostGrantStore;
use oms_wasm_host::WasmComponentTool;
use serde_json::{Value, json};

use super::{
    confined_process::ConfinedRpcToolHandle,
    module_grant::{ModuleGrant, refresh_epochs},
    supervisor::shutdown_all_collect_first_error,
};
use crate::{error::RuntimeError, kernel_bridge::canonical_json_bytes};

/// Build identity of built-in tools when the program names none.
const DEFAULT_BUILD_IDENTITY: &str = concat!("oms-runtime ", env!("CARGO_PKG_VERSION"));

/// Backing execution mechanism for a registered Slot 3 tool.
#[derive(Clone)]
pub enum ToolBackend {
    /// Trusted in-process Rust tool explicitly part of the runtime TCB.
    TrustedStatic(Arc<dyn Tool>),
    /// Out-of-process OS-confined Protobuf RPC tool mediated by the Host Capability Broker.
    ConfinedRpc(Arc<ConfinedRpcToolHandle>),
    /// Wasmtime Component Model (`ConfinedComponent`, WIT `oms:plugin@0.1.0`) tool
    /// running with zero ambient WASI authority and per-invocation isolated `wasmtime::Store`.
    ConfinedWasm(Arc<WasmComponentTool>),
}

impl std::fmt::Debug for ToolBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TrustedStatic(tool) => f
                .debug_tuple("TrustedStatic")
                .field(&tool.descriptor().tool_id)
                .finish(),
            Self::ConfinedRpc(handle) => f.debug_tuple("ConfinedRpc").field(handle).finish(),
            Self::ConfinedWasm(tool) => f
                .debug_tuple("ConfinedWasm")
                .field(&tool.descriptor().tool_id)
                .finish(),
        }
    }
}

/// Entry stored inside [`ToolRegistry`] binding a [`ToolDescriptor`] to its verified backend.
#[derive(Debug, Clone)]
pub struct RegisteredTool {
    pub descriptor: ToolDescriptor,
    pub module_digest: ArtifactDigest,
    pub trust_class: TrustClass,
    pub authorization_domain: Option<AuthorizationDomain>,
    /// What the host granted to the module of this tool. `None` for a tool whose capabilities the
    /// host itself declared: a built-in tool, or a component that the host loaded without a store.
    pub grant: Option<Arc<ModuleGrant>>,
    pub backend: ToolBackend,
    /// The module that the tool belongs to, as errors name it. `None` for a built-in tool.
    module: Option<String>,
}

impl RegisteredTool {
    /// The capabilities that a call with `arguments` needs. Only a built-in tool may derive them
    /// from the arguments. For other tools the whole list of the descriptor counts.
    pub(crate) fn call_capabilities(
        &self,
        arguments: &Value,
    ) -> Result<Vec<CapabilitySpec>, SdkError> {
        match &self.backend {
            ToolBackend::TrustedStatic(tool) => tool.invocation_capabilities(arguments),
            ToolBackend::ConfinedRpc(_) | ToolBackend::ConfinedWasm(_) => {
                Ok(self.descriptor.required_capabilities.clone())
            }
        }
    }

    /// The resources that a call with `arguments` uses. As with [`Self::call_capabilities`], only
    /// a built-in tool may derive them from the arguments.
    pub(crate) fn call_footprint(&self, arguments: &Value) -> Option<ConflictFootprint> {
        match &self.backend {
            ToolBackend::TrustedStatic(tool) => tool.invocation_footprint(arguments),
            ToolBackend::ConfinedRpc(_) | ToolBackend::ConfinedWasm(_) => {
                self.descriptor.conflict_footprint.clone()
            }
        }
    }

    /// Why the module of this tool takes no more calls, or `None` while it does.
    pub(crate) fn stop_reason(&self) -> Option<String> {
        match &self.backend {
            ToolBackend::ConfinedRpc(handle) => handle.stop_reason(),
            ToolBackend::TrustedStatic(_) | ToolBackend::ConfinedWasm(_) => {
                self.grant.as_ref().and_then(|grant| grant.revocation())
            }
        }
    }
}

/// Session-scoped registry of authorized tools (both `TrustedStatic` and `ConfinedRpc`).
#[derive(Debug, Clone, Default)]
pub struct ToolRegistry {
    tools: BTreeMap<String, RegisteredTool>,
    grants: Option<HostGrantStore>,
    build_identity: Option<String>,
}

impl ToolRegistry {
    /// Construct an empty [`ToolRegistry`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Read the policy and capability epochs from `grants` before every dispatch, so that a grant
    /// or a revocation by another process counts in this session at once.
    ///
    /// Loading a module from a store does this too.
    pub fn watch_grants(&mut self, grants: HostGrantStore) {
        self.grants = Some(grants);
    }

    /// Name the build that built-in tools belong to, for example the program, its version and its
    /// source commit. It becomes part of the module digest of tools that are registered later
    /// with [`Self::register_static`].
    pub fn set_build_identity(&mut self, identity: impl Into<String>) {
        self.build_identity = Some(identity.into());
    }

    /// Advance `epochs` to those of the watched grant store.
    pub(crate) fn refresh_epochs(&self, epochs: &LiveEpochFence) -> Result<(), SdkError> {
        match &self.grants {
            Some(grants) => refresh_epochs(grants, epochs),
            None => Ok(()),
        }
    }

    /// Register a trusted in-process Rust tool (`TrustClass::TrustedStatic`).
    ///
    /// Its module digest covers the build identity and the whole descriptor.
    pub fn register_static(&mut self, tool: Arc<dyn Tool>) -> Result<(), RuntimeError> {
        let identity = json!({
            "kind": "trusted-static",
            "build": self.build_identity.as_deref().unwrap_or(DEFAULT_BUILD_IDENTITY),
            "descriptor": serde_json::to_value(tool.descriptor())?,
        });
        let module_digest = ArtifactDigest::sha256_of(&canonical_json_bytes(&identity));
        let descriptor = tool.descriptor();
        if descriptor.tool_id.trim().is_empty() {
            return Err(RuntimeError::InvalidArgument(
                "tool_id must not be empty".to_owned(),
            ));
        }
        self.tools.insert(
            descriptor.tool_id.clone(),
            RegisteredTool {
                descriptor,
                module_digest,
                trust_class: TrustClass::TrustedStatic,
                authorization_domain: None,
                grant: None,
                backend: ToolBackend::TrustedStatic(tool),
                module: None,
            },
        );
        Ok(())
    }

    /// A module must not take over the name of a built-in tool or of a tool of another module,
    /// because the user could no longer tell which code runs, nor declare duplicate tool names
    /// within a single registration batch. It may replace its own tools across reloads.
    fn ensure_names_are_free<'a>(
        &self,
        module: &str,
        tool_ids: impl IntoIterator<Item = &'a str>,
    ) -> Result<(), RuntimeError> {
        let mut seen = BTreeSet::new();
        for tool_id in tool_ids {
            if !seen.insert(tool_id) {
                return Err(RuntimeError::InvalidArgument(format!(
                    "module `{module}` reported duplicate tool `{tool_id}`"
                )));
            }
            let Some(existing) = self.tools.get(tool_id) else {
                continue;
            };
            match existing.module.as_deref() {
                None => {
                    return Err(RuntimeError::InvalidArgument(format!(
                        "module `{module}` has a tool `{tool_id}`, and a module cannot replace a built-in tool; revoke the grant of the module or do not pass it with `--module`, or turn the built-in tool off (`--tools none` or a list without it)"
                    )));
                }
                Some(holder) if holder != module => {
                    return Err(RuntimeError::InvalidArgument(format!(
                        "module `{module}` has a tool `{tool_id}`, and module `{holder}` already has a tool with this name; revoke the grant of one of the two modules or do not pass it with `--module`"
                    )));
                }
                Some(_) => {}
            }
        }
        Ok(())
    }

    /// Register all tools of a running module. Their names were checked when it was started, and
    /// none may replace a built-in tool or a tool of another module.
    pub(super) fn register_confined(
        &mut self,
        handle: &Arc<ConfinedRpcToolHandle>,
    ) -> Result<(), RuntimeError> {
        let descriptors = handle.discovered_tools();
        let module = handle.module_identity().module_id.as_str();
        self.ensure_names_are_free(
            module,
            descriptors
                .iter()
                .map(|descriptor| descriptor.tool_id.as_str()),
        )?;
        for descriptor in descriptors {
            self.tools.insert(
                descriptor.tool_id.clone(),
                RegisteredTool {
                    descriptor: descriptor.clone(),
                    module_digest: handle.module_identity().artifact_digest.clone(),
                    trust_class: TrustClass::ConfinedNative,
                    authorization_domain: Some(handle.authorization_domain().clone()),
                    grant: Some(Arc::clone(handle.grant())),
                    backend: ToolBackend::ConfinedRpc(Arc::clone(handle)),
                    module: Some(module.to_owned()),
                },
            );
        }
        Ok(())
    }

    /// Register all tools of a WebAssembly component with the digest `module_digest`. Their names
    /// were checked when the component was loaded, and none may replace a built-in tool or a tool
    /// of another module. `module` names the component, also in errors. `grant` is the verified
    /// grant of a component from a store.
    pub(super) fn register_wasm_batch(
        &mut self,
        module: &str,
        tools: &[Arc<WasmComponentTool>],
        module_digest: &ArtifactDigest,
        grant: Option<&Arc<ModuleGrant>>,
    ) -> Result<(), RuntimeError> {
        let descriptors: Vec<ToolDescriptor> = tools.iter().map(|tool| tool.descriptor()).collect();
        self.ensure_names_are_free(
            module,
            descriptors
                .iter()
                .map(|descriptor| descriptor.tool_id.as_str()),
        )?;
        for (tool, descriptor) in tools.iter().zip(descriptors) {
            self.tools.insert(
                descriptor.tool_id.clone(),
                RegisteredTool {
                    descriptor,
                    module_digest: module_digest.clone(),
                    trust_class: TrustClass::ConfinedComponent,
                    authorization_domain: None,
                    grant: grant.map(Arc::clone),
                    backend: ToolBackend::ConfinedWasm(Arc::clone(tool)),
                    module: Some(module.to_owned()),
                },
            );
        }
        Ok(())
    }

    /// Look up a registered tool by `tool_id`.
    pub fn get(&self, tool_id: &str) -> Option<&RegisteredTool> {
        self.tools.get(tool_id)
    }

    /// Deterministically sorted [`ToolDescriptor`]s of all registered tools that can be called.
    /// Tools of a module that has stopped are left out.
    pub fn descriptors(&self) -> Vec<ToolDescriptor> {
        self.tools
            .values()
            .filter(|registered| registered.stop_reason().is_none())
            .map(|registered| registered.descriptor.clone())
            .collect()
    }

    /// Deterministically sorted [`ToolDescriptor`]s of callable tools mounted eagerly
    /// (`TopLevel` / [`crate::xdev::MountMode::Eager`]) for the top-level provider tool surface.
    pub fn eager_descriptors(&self) -> Vec<ToolDescriptor> {
        self.tools
            .values()
            .filter(|registered| {
                registered.stop_reason().is_none()
                    && registered.descriptor.mount_mode == oms_contracts::MountMode::TopLevel
            })
            .map(|registered| registered.descriptor.clone())
            .collect()
    }

    /// Deterministically sorted [`ToolDescriptor`]s of callable tools mounted lazily
    /// ([`crate::xdev::MountMode::LazyXdev`]).
    pub fn lazy_descriptors(&self) -> Vec<ToolDescriptor> {
        self.tools
            .values()
            .filter(|registered| {
                registered.stop_reason().is_none()
                    && registered.descriptor.mount_mode == oms_contracts::MountMode::LazyXdev
            })
            .map(|registered| registered.descriptor.clone())
            .collect()
    }

    /// Number of registered tools.
    pub fn len(&self) -> usize {
        self.tools.len()
    }

    /// Returns `true` if no tools are registered.
    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }

    /// Shut down all unique [`ConfinedRpcToolHandle`] processes referenced by this registry.
    ///
    /// Always attempts cleanup of every unique handle even when an earlier one returns an error,
    /// and returns the first error after all handles have been shut down.
    pub async fn shutdown_confined_tools(&self) -> Result<(), RuntimeError> {
        let mut seen: Vec<Arc<ConfinedRpcToolHandle>> = Vec::new();
        for reg in self.tools.values() {
            if let ToolBackend::ConfinedRpc(ref handle) = reg.backend {
                if !seen.iter().any(|existing| Arc::ptr_eq(existing, handle)) {
                    seen.push(Arc::clone(handle));
                }
            }
        }
        shutdown_all_collect_first_error(seen, |handle| async move { handle.shutdown().await })
            .await
    }
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use oms_contracts::{
        ApprovalSeverity, MountMode, SchedulingClass, SpeculationClass, ToolInvocation, ToolOutput,
    };
    use oms_sdk::ToolExecutionContext;

    use super::*;

    struct DummyBuiltinTool(&'static str);

    #[async_trait]
    impl Tool for DummyBuiltinTool {
        fn descriptor(&self) -> ToolDescriptor {
            ToolDescriptor {
                tool_id: self.0.to_owned(),
                description: "built-in test tool".to_owned(),
                input_schema_json: json!({"type": "object"}),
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
            _invocation: ToolInvocation,
            _ctx: ToolExecutionContext,
        ) -> Result<ToolOutput, SdkError> {
            Ok(ToolOutput {
                content_blocks: Vec::new(),
                artifacts: Vec::new(),
                details_json: json!({}),
                is_error: false,
            })
        }
    }

    #[test]
    fn module_tool_cannot_shadow_builtin_static_tool() {
        let mut registry = ToolRegistry::new();
        registry
            .register_static(Arc::new(DummyBuiltinTool("read_file")))
            .unwrap();
        let err = registry
            .ensure_names_are_free("test/module", ["custom_tool", "read_file"])
            .unwrap_err()
            .to_string();
        assert!(err.contains("cannot replace a built-in tool"), "{err}");
        registry
            .ensure_names_are_free("test/module", ["custom_tool", "other_tool"])
            .unwrap();
    }

    #[test]
    fn module_tool_cannot_shadow_a_tool_of_another_module() {
        let mut registry = ToolRegistry::new();
        let tool = Arc::new(DummyBuiltinTool("search"));
        registry.tools.insert(
            "search".to_owned(),
            RegisteredTool {
                descriptor: tool.descriptor(),
                module_digest: ArtifactDigest::sha256_of(b"first"),
                trust_class: TrustClass::ConfinedComponent,
                authorization_domain: None,
                grant: None,
                backend: ToolBackend::TrustedStatic(tool),
                module: Some("test/first".to_owned()),
            },
        );
        let err = registry
            .ensure_names_are_free("test/second", ["custom_tool", "search"])
            .unwrap_err()
            .to_string();
        for part in ["`search`", "`test/first`", "`test/second`"] {
            assert!(err.contains(part), "{err}");
        }
        registry
            .ensure_names_are_free("test/first", ["custom_tool", "search"])
            .unwrap();
    }

    #[test]
    fn module_cannot_register_duplicate_tool_ids_in_one_batch() {
        let registry = ToolRegistry::new();
        let err = registry
            .ensure_names_are_free("test/dup", ["foo", "bar", "foo"])
            .unwrap_err()
            .to_string();
        assert!(err.contains("duplicate tool `foo`"), "{err}");
    }
}
