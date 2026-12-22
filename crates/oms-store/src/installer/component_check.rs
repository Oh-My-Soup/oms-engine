//! Compiles a staged WebAssembly component and asks it for its tools.

use std::{collections::HashSet, path::Path};

use oms_contracts::ToolDescriptor;
use oms_sdk::Tool;
use oms_wasm_host::{WasmComponentConfig, WasmComponentHost, WasmHostError};

use crate::{
    error::StoreError, marketplace::QUARANTINE_BUNDLE_ENTRYPOINT, trust::SignedTargetEntry,
};

/// Compile the component at `entrypoint` and list its tools, with no host capabilities.
///
/// A quarantined marketplace plugin is packaged as a component, but its entrypoint is a JSON
/// document. It has no tools, and loading it as a component fails.
pub(super) async fn discover_component_tools(
    entrypoint: &Path,
    target: &SignedTargetEntry,
) -> Result<Vec<ToolDescriptor>, StoreError> {
    if target.entrypoint_rel_path.as_str() == QUARANTINE_BUNDLE_ENTRYPOINT {
        return Ok(Vec::new());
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
    Ok(tools)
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
