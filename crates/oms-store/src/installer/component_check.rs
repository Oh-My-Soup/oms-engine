//! Compiles a staged WebAssembly component and asks it for its tools.

use std::{collections::HashSet, fs::File, io::Read, path::Path};

use oms_contracts::{ContractSlot, ModuleManifest, ToolDescriptor};
use oms_sdk::Tool;
use oms_wasm_host::{WasmComponentConfig, WasmComponentHost, WasmHostError};

use crate::{
    error::StoreError,
    marketplace::{
        QUARANTINE_BUNDLE_ENTRYPOINT, QUARANTINE_BUNDLE_FEATURE, QuarantinedBundleDocument,
    },
    trust::SignedTargetEntry,
};

/// Maximum accepted size of `assets/quarantine-bundle.json` (16 MiB).
const MAX_QUARANTINE_BUNDLE_BYTES: usize = 16 * 1024 * 1024;

/// WebAssembly binary magic header (`\0asm`).
const WASM_MAGIC: [u8; 4] = *b"\0asm";

/// Compile the component at `entrypoint` and list its tools, with no host capabilities.
///
/// A quarantined marketplace plugin is packaged as a component, but its entrypoint must be a valid
/// [`QuarantinedBundleDocument`] JSON document matching `target` and declared by `manifest`. It
/// has no executable tools, and any WebAssembly binary disguised at that path is rejected.
///
/// Returns `(discovered_tools, is_quarantined_bundle)`.
pub(super) async fn discover_component_tools(
    entrypoint: &Path,
    target: &SignedTargetEntry,
    manifest: &ModuleManifest,
) -> Result<(Vec<ToolDescriptor>, bool), StoreError> {
    let declares_quarantine_feature = manifest.interfaces.iter().any(|iface| {
        iface.slot == ContractSlot::Tool
            && iface
                .negotiated_features
                .iter()
                .any(|feature| feature == QUARANTINE_BUNDLE_FEATURE)
    });

    if target.entrypoint_rel_path.as_str() == QUARANTINE_BUNDLE_ENTRYPOINT {
        if !declares_quarantine_feature {
            return Err(StoreError::ConfinementHandshakeFailed(format!(
                "entrypoint '{QUARANTINE_BUNDLE_ENTRYPOINT}' requires manifest feature '{QUARANTINE_BUNDLE_FEATURE}'"
            )));
        }
        validate_quarantined_bundle_entrypoint(entrypoint, target)?;
        return Ok((Vec::new(), true));
    }

    if declares_quarantine_feature {
        return Err(StoreError::ConfinementHandshakeFailed(format!(
            "manifest feature '{QUARANTINE_BUNDLE_FEATURE}' is only valid for entrypoint '{QUARANTINE_BUNDLE_ENTRYPOINT}'"
        )));
    }

    let host = WasmComponentHost::from_file(entrypoint, WasmComponentConfig::default())
        .map_err(|error| component_error(&error))?;
    let tools: Vec<ToolDescriptor> = host
        .load_tools_with_caps(|_| target.requested_capabilities.clone())
        .await
        .map_err(|error| component_error(&error))?
        .iter()
        .map(Tool::descriptor)
        .collect();
    check_tool_ids(&tools)?;
    Ok((tools, false))
}

/// Validate that a staged `assets/quarantine-bundle.json` entrypoint is a bounded, non-WASM
/// [`QuarantinedBundleDocument`] matching `target`.
fn validate_quarantined_bundle_entrypoint(
    entrypoint: &Path,
    target: &SignedTargetEntry,
) -> Result<(), StoreError> {
    let file = File::open(entrypoint)
        .map_err(|error| StoreError::io(format!("open '{}'", entrypoint.display()), error))?;
    let mut bytes = Vec::new();
    file.take(MAX_QUARANTINE_BUNDLE_BYTES.saturating_add(1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| StoreError::io(format!("read '{}'", entrypoint.display()), error))?;
    if bytes.len() > MAX_QUARANTINE_BUNDLE_BYTES {
        return Err(StoreError::ConfinementHandshakeFailed(format!(
            "quarantined bundle '{}' exceeds maximum size of {MAX_QUARANTINE_BUNDLE_BYTES} bytes",
            target.entrypoint_rel_path
        )));
    }
    if bytes.starts_with(&WASM_MAGIC) {
        return Err(StoreError::ConfinementHandshakeFailed(format!(
            "quarantined bundle entrypoint '{}' contains a WebAssembly binary instead of JSON",
            target.entrypoint_rel_path
        )));
    }
    let doc: QuarantinedBundleDocument = serde_json::from_slice(&bytes).map_err(|error| {
        StoreError::ConfinementHandshakeFailed(format!(
            "quarantined bundle entrypoint '{}' is not a valid QuarantinedBundleDocument JSON: {error}",
            target.entrypoint_rel_path
        ))
    })?;
    if doc.module_id != target.module_id.as_str()
        || doc.publisher_id != target.publisher_id.as_str()
        || doc.version != target.version
        || doc.trust_class != target.trust_class
    {
        return Err(StoreError::ConfinementHandshakeFailed(format!(
            "quarantined bundle document metadata does not match signed target '{}'",
            target.module_id
        )));
    }
    Ok(())
}

/// Check that every tool has a name of its own.
pub(super) fn check_tool_ids(tools: &[ToolDescriptor]) -> Result<(), StoreError> {
    let mut seen_ids = HashSet::with_capacity(tools.len());
    for tool in tools {
        if tool.tool_id.trim().is_empty() {
            return Err(StoreError::ConfinementHandshakeFailed(
                "tool descriptor reported empty tool_id".to_owned(),
            ));
        }
        if !seen_ids.insert(tool.tool_id.as_str()) {
            return Err(StoreError::ConfinementHandshakeFailed(format!(
                "duplicate tool_id '{}' reported during handshake",
                tool.tool_id
            )));
        }
    }
    Ok(())
}

fn component_error(error: &WasmHostError) -> StoreError {
    StoreError::ConfinementHandshakeFailed(format!("WebAssembly component: {error}"))
}
