//! `profile show`: active modules and grants of a context.

use std::path::Path;

use oms_store::StoreManager;

use crate::{
    AdminResult,
    context_scope::parse_context_scope,
    json_output::{print_json, print_line},
    store_access::open_grant_store,
};

/// Show the active modules, trust roots and grants of a context. `heading` is the first line of
/// the text output.
pub fn show(
    data_dir: &Path,
    context_raw: &str,
    heading: &str,
    json_output: bool,
) -> AdminResult<()> {
    let (context, _project_path) = parse_context_scope(context_raw)?;
    let grant_store = open_grant_store(data_dir, None)?;
    let store_mgr = StoreManager::new(data_dir.to_path_buf(), grant_store);

    let summary = store_mgr
        .show_profile(&context)
        .map_err(|error| format!("failed to inspect profile: {error}"))?;

    if json_output {
        return print_json(&summary);
    }
    print_line(format_args!("{heading}"))?;
    print_line(format_args!("  context_key      : {}", summary.context_key))?;
    print_line(format_args!(
        "  data_root        : {}",
        summary.data_root.display()
    ))?;
    print_line(format_args!(
        "  lockfile         : {}",
        summary.lockfile_path.display()
    ))?;
    print_line(format_args!(
        "  policy_epoch     : {}",
        summary.policy_epoch.as_u64()
    ))?;
    print_line(format_args!(
        "  capability_epoch : {}",
        summary.capability_epoch.as_u64()
    ))?;
    print_line(format_args!(
        "  active_modules   : {}",
        summary.active_modules.len()
    ))?;
    for module in &summary.active_modules {
        let tools: Vec<&str> = module
            .discovered_tools
            .iter()
            .map(|tool| tool.tool_id.as_str())
            .collect();
        let digest_hex = module.identity.artifact_digest.as_hex();
        let digest_short = digest_hex.get(..16).unwrap_or(digest_hex);
        print_line(format_args!(
            "    - {}@{} (trust_root={}, digest={}..., authorized={}, tools=[{}])",
            module.identity.module_id,
            module.identity.version,
            module.identity.store_trust_root_id,
            digest_short,
            module.grant_check.is_authorized(),
            tools.join(", ")
        ))?;
    }
    print_line(format_args!(
        "  context_grants   : {}",
        summary.context_grants.len()
    ))?;
    Ok(())
}
