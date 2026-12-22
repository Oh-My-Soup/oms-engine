//! Registered tools and the backends that run them.

use std::{collections::BTreeMap, sync::Arc};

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
        let digest = ArtifactDigest::sha256_of(&canonical_json_bytes(&identity));
        self.register_static_with_digest(tool, digest)
    }

    /// Register a trusted in-process Rust tool with an explicit [`ArtifactDigest`].
    pub fn register_static_with_digest(
        &mut self,
        tool: Arc<dyn Tool>,
        module_digest: ArtifactDigest,
    ) -> Result<(), RuntimeError> {
        let descriptor = tool.descriptor();
        if descriptor.tool_id.trim().is_empty() {
            return Err(RuntimeError::InvalidArgument(
                "tool_id must not be empty".to_owned(),
            ));
        }
        let tool_id = descriptor.tool_id.clone();
        self.tools.insert(
            tool_id,
            RegisteredTool {
                descriptor,
                module_digest,
                trust_class: TrustClass::TrustedStatic,
                authorization_domain: None,
                grant: None,
                backend: ToolBackend::TrustedStatic(tool),
            },
        );
        Ok(())
    }

    /// Register a tool exposed by an active [`ConfinedRpcToolHandle`].
    pub fn register_confined(
        &mut self,
        descriptor: ToolDescriptor,
        handle: Arc<ConfinedRpcToolHandle>,
    ) -> Result<(), RuntimeError> {
        if descriptor.tool_id.trim().is_empty() {
            return Err(RuntimeError::InvalidArgument(
                "confined tool_id must not be empty".to_owned(),
            ));
        }
        let tool_id = descriptor.tool_id.clone();
        let module_digest = handle.module_identity().artifact_digest.clone();
        let auth_domain = handle.authorization_domain().clone();
        let grant = Arc::clone(handle.grant());
        self.tools.insert(
            tool_id,
            RegisteredTool {
                descriptor,
                module_digest,
                trust_class: TrustClass::ConfinedNative,
                authorization_domain: Some(auth_domain),
                grant: Some(grant),
                backend: ToolBackend::ConfinedRpc(handle),
            },
        );
        Ok(())
    }

    /// Register a Wasmtime Component Model tool (`TrustClass::ConfinedComponent`).
    pub fn register_wasm(&mut self, tool: Arc<WasmComponentTool>) -> Result<(), RuntimeError> {
        let descriptor = tool.descriptor();
        let digest =
            ArtifactDigest::sha256_of(format!("confined-wasm:{}", descriptor.tool_id).as_bytes());
        self.register_wasm_with_digest(tool, digest)
    }

    /// Register a Wasmtime Component Model tool (`TrustClass::ConfinedComponent`) bound to an
    /// explicit `.wasm` [`ArtifactDigest`].
    pub fn register_wasm_with_digest(
        &mut self,
        tool: Arc<WasmComponentTool>,
        module_digest: ArtifactDigest,
    ) -> Result<(), RuntimeError> {
        self.insert_wasm(tool, module_digest, None)
    }

    /// Register a component tool that runs under a verified `grant`.
    pub(super) fn register_granted_wasm(
        &mut self,
        tool: Arc<WasmComponentTool>,
        module_digest: ArtifactDigest,
        grant: Arc<ModuleGrant>,
    ) -> Result<(), RuntimeError> {
        self.insert_wasm(tool, module_digest, Some(grant))
    }

    fn insert_wasm(
        &mut self,
        tool: Arc<WasmComponentTool>,
        module_digest: ArtifactDigest,
        grant: Option<Arc<ModuleGrant>>,
    ) -> Result<(), RuntimeError> {
        let descriptor = tool.descriptor();
        if descriptor.tool_id.trim().is_empty() {
            return Err(RuntimeError::InvalidArgument(
                "wasm tool_id must not be empty".to_owned(),
            ));
        }
        let tool_id = descriptor.tool_id.clone();
        self.tools.insert(
            tool_id,
            RegisteredTool {
                descriptor,
                module_digest,
                trust_class: TrustClass::ConfinedComponent,
                authorization_domain: None,
                grant,
                backend: ToolBackend::ConfinedWasm(tool),
            },
        );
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
    /// Always attempts cleanup of EVERY unique handle even when an earlier handle returns an
    /// error, returning the first error encountered after all handles have been shut down (`L5`).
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
