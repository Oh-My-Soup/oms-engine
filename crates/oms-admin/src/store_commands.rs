//! Local signed module stores: create one, publish to it, install from it and verify an
//! installed module.

use std::path::Path;

use oms_contracts::{ModuleManifest, StoreTrustRootId, TargetTriple};
use oms_platform_user::private::create_dir_all;
use oms_store::{
    STORE_INDEX_FILENAME, STORE_INDEX_SIG_FILENAME, SignedTargetEntry, StoreConfig, StoreKeypair,
    StoreManager, TrustedStoreRoot, VerifyReport, execution_context_key, manifest_for_publishing,
    package_module_tar_gz, sign_local_store, write_packaged_artifact_to_store,
};
use serde::Serialize;

use crate::{
    AdminResult,
    context_scope::parse_context_scope,
    input_file::{read_bytes, read_text},
    installed_module::InstallOutput,
    json_output::{print_json, print_line},
    signing_keys::{load_store_keypair, write_store_keypair},
    store_access::{current_policy_epoch, now_unix_secs, open_grant_store, parse_trust_root_id},
};

/// Options of `store init-dev`.
#[derive(Debug)]
pub struct InitDevRequest<'a> {
    pub store_dir: &'a Path,
    pub key_out: &'a Path,
    pub pubkey_out: &'a Path,
    pub trust_root: &'a str,
}

/// Options of `store publish-dev`.
#[derive(Debug)]
pub struct PublishDevRequest<'a> {
    pub store_dir: &'a Path,
    pub key_file: &'a Path,
    pub trust_root: &'a str,
    pub manifest: &'a Path,
    pub binary: &'a Path,
    /// Target triple that a native `binary` was built for. `None` is the target of this program.
    pub target: Option<&'a str>,
}

/// Options of `store install`.
#[derive(Debug)]
pub struct InstallRequest<'a> {
    pub module_id: &'a str,
    pub data_dir: &'a Path,
    pub store_root: &'a str,
    pub pubkey: &'a str,
    pub trust_root: &'a str,
    pub version: Option<&'a str>,
    /// Value of `--context`, for example `user` or `project:/path`.
    pub context: &'a str,
    pub allow_ungranted: bool,
}

#[derive(Debug, Serialize)]
struct InitDevOutput<'a> {
    trust_root_id: &'a str,
    store_dir: &'a Path,
    secret_key_path: &'a Path,
    public_key_path: &'a Path,
    public_key_hex: &'a str,
    index_path: &'a Path,
    signature_path: &'a Path,
    signature_hex: &'a str,
}

#[derive(Debug, Serialize)]
struct PublishDevOutput<'a> {
    trust_root_id: &'a str,
    module_id: &'a str,
    publisher_id: &'a str,
    version: String,
    target_triple: &'a str,
    artifact_digest: &'a str,
    manifest_sha256: &'a str,
    archive_rel_path: &'a str,
    entrypoint_rel_path: &'a str,
    total_targets_in_index: usize,
    signature_hex: &'a str,
}

/// Create a local store with a new Ed25519 keypair and a signed empty index.
pub fn init_dev(request: &InitDevRequest<'_>, json_output: bool) -> AdminResult<()> {
    let trust_root_id = parse_trust_root_id("--trust-root", request.trust_root)?;

    let keypair = StoreKeypair::generate();
    let pubkey_hex = keypair.public_key_hex();

    // Sanity-check hex encoding round-trip (uses `hex` crate explicitly).
    let decoded_pub = hex::decode(&pubkey_hex)
        .map_err(|error| format!("internal error decoding generated public key hex: {error}"))?;
    if decoded_pub.len() != 32 {
        return Err("internal error: generated Ed25519 public key was not 32 bytes".to_owned());
    }

    // The new key can replace the only copy of an older one, so refuse a directory that cannot
    // hold the store before that.
    TrustedStoreRoot::new(
        trust_root_id.clone(),
        pubkey_hex.as_str(),
        request.store_dir,
    )
    .map_err(|error| format!("invalid --store-dir: {error}"))?;
    create_dir_all(request.store_dir).map_err(|error| {
        format!(
            "failed to create --store-dir `{}`: {error}",
            request.store_dir.display()
        )
    })?;
    write_store_keypair(&keypair, request.key_out, request.pubkey_out)?;

    let (trusted_root, _index, sig_hex) = sign_local_store(
        request.store_dir,
        trust_root_id.clone(),
        &keypair,
        Vec::new(),
        now_unix_secs(),
    )
    .map_err(|error| format!("failed to initialize signed local store: {error}"))?;

    let index_path = trusted_root.index_path();
    let signature_path = trusted_root.signature_path();
    let out = InitDevOutput {
        trust_root_id: trust_root_id.as_str(),
        store_dir: request.store_dir,
        secret_key_path: request.key_out,
        public_key_path: request.pubkey_out,
        public_key_hex: &pubkey_hex,
        index_path: &index_path,
        signature_path: &signature_path,
        signature_hex: &sig_hex,
    };

    if json_output {
        print_json(&out)?;
    } else {
        print_line(format_args!("Initialized signed dev store:"))?;
        print_line(format_args!("  trust_root : {}", out.trust_root_id))?;
        print_line(format_args!("  store_dir  : {}", out.store_dir.display()))?;
        print_line(format_args!(
            "  secret_key : {} ({})",
            out.secret_key_path.display(),
            if cfg!(unix) {
                "mode 0600"
            } else {
                "only you can read it"
            }
        ))?;
        print_line(format_args!(
            "  public_key : {}",
            out.public_key_path.display()
        ))?;
        print_line(format_args!("  pubkey_hex : {}", out.public_key_hex))?;
        print_line(format_args!("  index_path : {}", out.index_path.display()))?;
        print_line(format_args!(
            "  sig_path   : {}",
            out.signature_path.display()
        ))?;
    }
    Ok(())
}

/// Package a module into a local store and sign the index again.
pub fn publish_dev(request: &PublishDevRequest<'_>, json_output: bool) -> AdminResult<()> {
    let trust_root_id = parse_trust_root_id("--trust-root", request.trust_root)?;
    let keypair = load_store_keypair("--key-file", request.key_file)?;
    let (manifest, binary_bytes) =
        read_module_source(request.manifest, request.binary, request.target)?;
    let mut targets = load_existing_targets(request.store_dir, &trust_root_id, &keypair)?;

    let packaged = package_module_tar_gz(&manifest, &binary_bytes, &[])
        .map_err(|error| format!("failed to package module archive: {error}"))?;
    let target = write_packaged_artifact_to_store(request.store_dir, &trust_root_id, &packaged)
        .map_err(|error| format!("failed to write packaged artifact into store: {error}"))?;
    replace_target(&mut targets, &target);

    let (_trusted_root, signed_index, sig_hex) = sign_local_store(
        request.store_dir,
        trust_root_id.clone(),
        &keypair,
        targets,
        now_unix_secs(),
    )
    .map_err(|error| format!("failed to sign updated store index: {error}"))?;

    let out = PublishDevOutput {
        trust_root_id: trust_root_id.as_str(),
        module_id: target.module_id.as_str(),
        publisher_id: target.publisher_id.as_str(),
        version: target.version.to_string(),
        target_triple: target.target_triple.as_str(),
        artifact_digest: target.artifact_digest.as_hex(),
        manifest_sha256: target.manifest_sha256.as_hex(),
        archive_rel_path: target.archive_rel_path.as_str(),
        entrypoint_rel_path: target.entrypoint_rel_path.as_str(),
        total_targets_in_index: signed_index.targets.len(),
        signature_hex: &sig_hex,
    };

    if json_output {
        print_json(&out)?;
    } else {
        print_line(format_args!("Published signed module artifact:"))?;
        print_line(format_args!(
            "  module_id       : {}@{}",
            out.module_id, out.version
        ))?;
        print_line(format_args!("  publisher_id    : {}", out.publisher_id))?;
        print_line(format_args!("  trust_root      : {}", out.trust_root_id))?;
        print_line(format_args!("  target_triple   : {}", out.target_triple))?;
        print_line(format_args!("  artifact_sha256 : {}", out.artifact_digest))?;
        print_line(format_args!("  manifest_sha256 : {}", out.manifest_sha256))?;
        print_line(format_args!("  archive_path    : {}", out.archive_rel_path))?;
        print_line(format_args!(
            "  targets_signed  : {}",
            out.total_targets_in_index
        ))?;
    }
    Ok(())
}

/// Read the `--manifest` and `--binary` files of a module to publish for `--target`.
pub(crate) fn read_module_source(
    manifest_path: &Path,
    binary_path: &Path,
    target: Option<&str>,
) -> AdminResult<(ModuleManifest, Vec<u8>)> {
    let manifest_toml = read_text("--manifest", manifest_path)?;
    let manifest = ModuleManifest::from_toml_str(&manifest_toml).map_err(|error| {
        format!(
            "invalid module manifest `{}`: {error}",
            manifest_path.display()
        )
    })?;
    let binary_bytes = read_bytes("--binary", binary_path)?;
    let target = target
        .map(|raw| TargetTriple::new(raw.trim()))
        .transpose()
        .map_err(|error| format!("invalid --target: {error}"))?;
    let manifest = manifest_for_publishing(manifest, &binary_bytes, target)
        .map_err(|error| format!("cannot publish `{}`: {error}", binary_path.display()))?;
    Ok((manifest, binary_bytes))
}

/// Keep the verified targets of an existing index. When only one of the two files is left,
/// verification fails here, so the index is not replaced by an empty one.
fn load_existing_targets(
    store_dir: &Path,
    trust_root_id: &StoreTrustRootId,
    keypair: &StoreKeypair,
) -> AdminResult<Vec<SignedTargetEntry>> {
    if !store_dir.join(STORE_INDEX_FILENAME).exists()
        && !store_dir.join(STORE_INDEX_SIG_FILENAME).exists()
    {
        return Ok(Vec::new());
    }
    let existing_root = TrustedStoreRoot::new(
        trust_root_id.clone(),
        keypair.public_key_hex(),
        store_dir.to_path_buf(),
    )
    .map_err(|error| format!("failed to construct trust root for existing store: {error}"))?;
    let verified = existing_root.load_verified_index().map_err(|error| {
        format!("existing store index failed verification before publish: {error}")
    })?;
    Ok(verified.index.targets)
}

/// Add `target`, replacing an existing target with matching (`module_id`, `version`,
/// `target_triple`), if any.
pub(crate) fn replace_target(targets: &mut Vec<SignedTargetEntry>, target: &SignedTargetEntry) {
    targets.retain(|existing| {
        !(existing.module_id == target.module_id
            && existing.version == target.version
            && existing.target_triple == target.target_triple)
    });
    targets.push(target.clone());
}

/// Install a module from a local signed store.
pub async fn install(request: &InstallRequest<'_>, json_output: bool) -> AdminResult<()> {
    let trust_root_id = parse_trust_root_id("--trust-root", request.trust_root)?;
    let (context, project_path) = parse_context_scope(request.context)?;

    let store_cfg = StoreConfig::from_source(
        trust_root_id,
        request.pubkey.trim(),
        request.store_root.trim(),
    );

    let grant_store = open_grant_store(request.data_dir, project_path.as_deref())?;
    let policy_epoch = current_policy_epoch(&grant_store)?;

    let store_mgr = StoreManager::new(request.data_dir.to_path_buf(), grant_store);
    let installed = store_mgr
        .install_from_store_config(
            &store_cfg,
            request.module_id,
            request.version,
            &context,
            policy_epoch,
            request.allow_ungranted,
        )
        .await
        .map_err(|error| format!("module install failed: {error}"))?;
    let out = InstallOutput::from(installed);

    if json_output {
        print_json(&out)?;
    } else {
        print_line(format_args!("Installed confined module:"))?;
        out.print_details()?;
    }
    Ok(())
}

/// Check the files, the lockfile and the grant of an installed module.
pub fn verify(
    module_id: &str,
    data_dir: &Path,
    context_raw: &str,
    json_output: bool,
) -> AdminResult<()> {
    let (context, _project_path) = parse_context_scope(context_raw)?;
    let grant_store = open_grant_store(data_dir, None)?;
    let store_mgr = StoreManager::new(data_dir.to_path_buf(), grant_store);

    let report = store_mgr
        .verify_installed(module_id, &context)
        .map_err(|error| format!("verification failed for `{module_id}`: {error}"))?;

    let authorized = report.grant_check.is_authorized();
    if json_output {
        print_json(&report)?;
    } else if authorized {
        print_verify_report(&report)?;
    }
    if !authorized {
        return Err(format!(
            "module `{module_id}` integrity passed but is NOT authorized in context `{}`: {:?}",
            execution_context_key(&context),
            report.grant_check
        ));
    }
    Ok(())
}

/// Print the report of a module that is authorized in the context.
fn print_verify_report(report: &VerifyReport) -> AdminResult<()> {
    let tools: Vec<&str> = report
        .discovered_tools
        .iter()
        .map(|tool| tool.tool_id.as_str())
        .collect();
    print_line(format_args!("Verified installed module:"))?;
    print_line(format_args!(
        "  module           : {}@{}",
        report.identity.module_id, report.identity.version
    ))?;
    print_line(format_args!(
        "  trust_root       : {}",
        report.identity.store_trust_root_id
    ))?;
    print_line(format_args!(
        "  artifact_sha256  : {}",
        report.identity.artifact_digest.as_hex()
    ))?;
    print_line(format_args!(
        "  verified_files   : {}",
        report.verified_file_count
    ))?;
    print_line(format_args!(
        "  lockfile_ok      : {}",
        report.lockfile_verified
    ))?;
    print_line(format_args!("  grant_authorized : true"))?;
    print_line(format_args!("  discovered_tools : [{}]", tools.join(", ")))?;
    Ok(())
}
