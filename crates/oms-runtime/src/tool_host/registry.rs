//! Registered tools and the backends that run them.

use std::{collections::BTreeMap, sync::Arc};

use oms_contracts::{ArtifactDigest, AuthorizationDomain, ToolDescriptor, TrustClass};
use oms_sdk::Tool;
use oms_wasm_host::WasmComponentTool;

use super::{
    confined_process::ConfinedRpcToolHandle, supervisor::shutdown_all_collect_first_error,
};
use crate::error::RuntimeError;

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
    pub backend: ToolBackend,
}

/// Session-scoped registry of authorized tools (both `TrustedStatic` and `ConfinedRpc`).
#[derive(Debug, Clone, Default)]
pub struct ToolRegistry {
    tools: BTreeMap<String, RegisteredTool>,
}

impl ToolRegistry {
    /// Construct an empty [`ToolRegistry`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a trusted in-process Rust tool (`TrustClass::TrustedStatic`).
    pub fn register_static(&mut self, tool: Arc<dyn Tool>) -> Result<(), RuntimeError> {
        let descriptor = tool.descriptor();
        let digest =
            ArtifactDigest::sha256_of(format!("trusted-static:{}", descriptor.tool_id).as_bytes());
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
        self.tools.insert(
            tool_id,
            RegisteredTool {
                descriptor,
                module_digest,
                trust_class: TrustClass::ConfinedNative,
                authorization_domain: Some(auth_domain),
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
                backend: ToolBackend::ConfinedWasm(tool),
            },
        );
        Ok(())
    }

    /// Look up a registered tool by `tool_id`.
    pub fn get(&self, tool_id: &str) -> Option<&RegisteredTool> {
        self.tools.get(tool_id)
    }

    /// Deterministically sorted slice of all registered [`ToolDescriptor`]s.
    pub fn descriptors(&self) -> Vec<ToolDescriptor> {
        self.tools
            .values()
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
