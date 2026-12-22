//! `store install-oci`: installs a module from an OCI registry.

#![expect(clippy::print_stdout, reason = "command line output")]

use std::path::Path;

use oms_contracts::ExecutionContextScope;
use oms_store::{
    OciArtifactRef, OciAttestationEnvelope, OciAuthAnchor, OciStoreClient, OciTrustRoot,
    StoreManager, project_context_scope,
};
use serde::Serialize;

use crate::{
    AdminResult,
    context_scope::parse_context_scope,
    input_file::read_bytes,
    installed_module::InstallOutput,
    json_output::print_json,
    store_access::{current_policy_epoch, open_grant_store, parse_trust_root_id},
};

/// Options of `store install-oci`.
#[derive(Debug)]
pub struct InstallOciRequest<'a> {
    /// Reference with a digest: `oci://<host[:port]>/<namespace>/<repo>@sha256:<64-hex>`.
    pub oci_ref: &'a str,
    pub attestation_file: &'a Path,
    pub trust_root_id: &'a str,
    pub public_key_hex: &'a str,
    pub data_dir: &'a Path,
    /// Cannot be combined with `context`.
    pub project_dir: Option<&'a Path>,
    /// Value of `--context`, for example `user` or `project:/path`.
    pub context: Option<&'a str>,
    pub allow_ungranted: bool,
}

#[derive(Debug, Serialize)]
struct InstallOciOutput {
    oci_ref: String,
    #[serde(flatten)]
    installed: InstallOutput,
}

/// Install a module that is pinned by digest and signed by the trust root.
pub async fn install_oci(request: &InstallOciRequest<'_>, json_output: bool) -> AdminResult<()> {
    // Reject mutable tags (`:latest`, `:0.1.0`, unpinned repos) immediately fail-closed (`R20`, `R21`).
    let oci_ref = request.oci_ref.trim();
    let parsed_oci_ref = OciArtifactRef::parse(oci_ref)
        .map_err(|error| format!("OCI reference rejected: {error}"))?;

    let trust_root_id = parse_trust_root_id("--trust-root-id", request.trust_root_id)?;
    let trusted_root = OciTrustRoot::new(trust_root_id, request.public_key_hex.trim())
        .map_err(|error| format!("invalid OCI trust root / --public-key-hex: {error}"))?;

    let (context, project_path) = match (request.project_dir, request.context) {
        (Some(_), Some(_)) => {
            return Err("specify either --project-dir or --context, not both".to_owned());
        }
        (Some(project), None) => (project_context_scope(project), Some(project.to_path_buf())),
        (None, Some(raw_ctx)) => parse_context_scope(raw_ctx)?,
        (None, None) => (ExecutionContextScope::UserGlobal, None),
    };

    let att_bytes = read_bytes("--attestation-file", request.attestation_file)?;
    let signed_entry: OciAttestationEnvelope =
        serde_json::from_slice(&att_bytes).map_err(|error| {
            format!(
                "invalid OCI attestation JSON in `{}`: {error}",
                request.attestation_file.display()
            )
        })?;
    let auth_anchor = OciAuthAnchor::SignedTargetAttestation {
        trusted_root,
        signed_entry,
    };

    let grant_store = open_grant_store(request.data_dir, project_path.as_deref())?;
    let policy_epoch = current_policy_epoch(&grant_store)?;

    let oci_client = OciStoreClient::new();
    let store_mgr = StoreManager::new(request.data_dir.to_path_buf(), grant_store);
    let installed = store_mgr
        .install_from_oci_with_client(
            &oci_client,
            oci_ref,
            &auth_anchor,
            &context,
            policy_epoch,
            request.allow_ungranted,
        )
        .await
        .map_err(|error| format!("OCI module install failed: {error}"))?;
    let out = InstallOciOutput {
        oci_ref: parsed_oci_ref.to_uri(),
        installed: InstallOutput::from(installed),
    };

    if json_output {
        print_json(&out)?;
    } else {
        println!("Installed pinned & attested OCI v2 module:");
        println!("  oci_ref          : {}", out.oci_ref);
        out.installed.print_details();
    }
    Ok(())
}
