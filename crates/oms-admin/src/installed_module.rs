//! Output of the install commands.

use std::path::PathBuf;

use oms_store::InstalledModule;
use serde::Serialize;

use crate::{AdminResult, json_output::print_line};

#[derive(Debug, Serialize)]
pub(crate) struct InstallOutput {
    module_id: String,
    version: String,
    target_triple: String,
    trust_root_id: String,
    artifact_digest: String,
    activated: bool,
    generation_dir: PathBuf,
    entrypoint_path: PathBuf,
    discovered_tools: Vec<String>,
    grant_authorized: bool,
}

impl From<InstalledModule> for InstallOutput {
    fn from(installed: InstalledModule) -> Self {
        Self {
            module_id: installed.identity.module_id.as_str().to_owned(),
            version: installed.identity.version.to_string(),
            target_triple: installed.identity.target_triple.as_str().to_owned(),
            trust_root_id: installed.identity.store_trust_root_id.as_str().to_owned(),
            artifact_digest: installed.identity.artifact_digest.as_hex().to_owned(),
            activated: installed.activated,
            generation_dir: installed.generation_dir,
            entrypoint_path: installed.entrypoint_path,
            discovered_tools: installed
                .discovered_tools
                .into_iter()
                .map(|tool| tool.tool_id)
                .collect(),
            grant_authorized: installed.grant_check.is_authorized(),
        }
    }
}

impl InstallOutput {
    /// Print the lines below the heading.
    pub(crate) fn print_details(&self) -> AdminResult<()> {
        print_line(format_args!(
            "  module           : {}@{}",
            self.module_id, self.version
        ))?;
        print_line(format_args!("  trust_root       : {}", self.trust_root_id))?;
        print_line(format_args!(
            "  artifact_sha256  : {}",
            self.artifact_digest
        ))?;
        print_line(format_args!("  activated        : {}", self.activated))?;
        print_line(format_args!(
            "  generation_dir   : {}",
            self.generation_dir.display()
        ))?;
        print_line(format_args!(
            "  entrypoint       : {}",
            self.entrypoint_path.display()
        ))?;
        print_line(format_args!(
            "  discovered_tools : [{}]",
            self.discovered_tools.join(", ")
        ))?;
        Ok(())
    }
}
