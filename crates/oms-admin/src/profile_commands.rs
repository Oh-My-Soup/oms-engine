//! `profile show`: active modules and grants of a context.

#![expect(clippy::print_stdout, reason = "command line output")]

use std::path::Path;

use oms_store::StoreManager;

use crate::{
    AdminResult, context_scope::parse_context_scope, json_output::print_json,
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
    println!("{heading}");
    println!("  context_key      : {}", summary.context_key);
    println!("  data_root        : {}", summary.data_root.display());
    println!("  lockfile         : {}", summary.lockfile_path.display());
    println!("  policy_epoch     : {}", summary.policy_epoch.as_u64());
    println!("  capability_epoch : {}", summary.capability_epoch.as_u64());
    println!("  active_modules   : {}", summary.active_modules.len());
    for module in &summary.active_modules {
        let tools: Vec<&str> = module
            .discovered_tools
            .iter()
            .map(|tool| tool.tool_id.as_str())
            .collect();
        let digest_hex = module.identity.artifact_digest.as_hex();
        let digest_short = digest_hex.get(..16).unwrap_or(digest_hex);
        println!(
            "    - {}@{} (trust_root={}, digest={}..., authorized={}, tools=[{}])",
            module.identity.module_id,
            module.identity.version,
            module.identity.store_trust_root_id,
            digest_short,
            module.grant_check.is_authorized(),
            tools.join(", ")
        );
    }
    println!("  context_grants   : {}", summary.context_grants.len());
    Ok(())
}
