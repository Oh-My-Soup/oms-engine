//! TUF repositories: publish a module to one and install a module from one (Phase 2).

use std::{collections::BTreeMap, fs, path::Path};

use oms_contracts::StoreTrustRootId;
use oms_store::{
    SignedTargetEntry, SignedTufRole, StoreManager, TufBootstrapRoot, TufRemoteStoreConfig,
    TufRepositoryPublisher, TufSigningKey, TufStateStore, TufTargetsRole, package_module_tar_gz,
};
use serde::Serialize;

use crate::{
    AdminResult,
    context_scope::parse_context_scope,
    installed_module::InstallOutput,
    json_output::{print_json, print_line},
    private_file::write_public_file,
    signing_keys::{load_store_keypair, write_store_keypair},
    store_access::{current_policy_epoch, now_unix_secs, open_grant_store, parse_trust_root_id},
    store_commands::{read_module_source, replace_target},
};

/// Options of `store publish-tuf`.
#[derive(Debug)]
pub struct PublishTufRequest<'a> {
    pub repo_dir: &'a Path,
    pub trust_root: &'a str,
    pub key_out: &'a Path,
    pub pubkey_out: &'a Path,
    pub bootstrap_out: &'a Path,
    pub manifest: &'a Path,
    pub binary: &'a Path,
    /// Target triple that a native `binary` was built for. `None` is the target of this program.
    pub target: Option<&'a str>,
    /// Key of an existing repository. Without it a new key and a new root are created.
    pub key_in: Option<&'a Path>,
    pub threshold: u64,
    pub expires_in_secs: u64,
    pub metadata_version: Option<u64>,
}

/// Options of `store install-tuf`.
#[derive(Debug)]
pub struct InstallTufRequest<'a> {
    pub module_id: &'a str,
    pub data_dir: &'a Path,
    pub repo_url: &'a str,
    pub bootstrap_root: &'a Path,
    pub trust_root: &'a str,
    /// Use only the cached metadata and artifacts.
    pub offline: bool,
    pub version: Option<&'a str>,
    /// Value of `--context`, for example `user` or `project:/path`.
    pub context: &'a str,
    pub allow_ungranted: bool,
}

/// Where to find a TUF repository, and the root that proves it.
pub(crate) struct TufRemoteOptions<'a> {
    pub(crate) repo_url: &'a str,
    pub(crate) bootstrap_root: &'a Path,
    pub(crate) offline: bool,
}

#[derive(Debug, Serialize)]
struct PublishTufOutput<'a> {
    trust_root_id: &'a str,
    repo_dir: &'a Path,
    secret_key_path: &'a Path,
    public_key_path: &'a Path,
    bootstrap_root_path: &'a Path,
    key_id: u64,
    public_key_hex: String,
    threshold: u64,
    root_version: u64,
    targets_version: u64,
    snapshot_version: u64,
    timestamp_version: u64,
    expires_at_unix_secs: u64,
    module_id: &'a str,
    publisher_id: &'a str,
    version: String,
    target_triple: &'a str,
    artifact_digest: &'a str,
    manifest_sha256: &'a str,
    archive_rel_path: &'a str,
    entrypoint_rel_path: &'a str,
    targets_sha256: &'a str,
    snapshot_sha256: &'a str,
    total_targets: usize,
}

/// Load the `--bootstrap-root` file and build the configuration of a remote repository.
pub(crate) fn tuf_remote_config(
    trust_root_id: StoreTrustRootId,
    remote: &TufRemoteOptions<'_>,
) -> AdminResult<TufRemoteStoreConfig> {
    let bootstrap =
        TufBootstrapRoot::from_trusted_path(trust_root_id.clone(), remote.bootstrap_root)
            .map_err(|error| format!("failed to load TUF --bootstrap-root: {error}"))?;
    let config = TufRemoteStoreConfig::new(trust_root_id, remote.repo_url.trim(), bootstrap)
        .map_err(|error| format!("invalid TUF remote configuration: {error}"))?;
    Ok(config.with_offline(remote.offline))
}

/// Open the TUF state store, which must be outside `project_path`.
pub(crate) fn open_tuf_state(
    store_mgr: &StoreManager,
    project_path: Option<&Path>,
) -> AdminResult<TufStateStore> {
    let tuf_state = store_mgr
        .open_tuf_state_store()
        .map_err(|error| format!("failed to open TufStateStore: {error}"))?;
    if let Some(project) = project_path {
        tuf_state
            .assert_outside_project(project)
            .map_err(|error| format!("unsafe TUF state store location: {error}"))?;
    }
    Ok(tuf_state)
}

/// Read the targets of an existing `targets.json`, and the version that follows it.
///
/// The caller signs these entries again, so the file must carry a valid signature by `signer`.
/// Expired metadata is accepted, because publishing again is how it is renewed.
fn load_targets_signed_by(
    signer: &TufSigningKey,
    path: &Path,
    trust_root_id: &StoreTrustRootId,
) -> AdminResult<(Vec<SignedTargetEntry>, u64)> {
    let raw = fs::read(path)
        .map_err(|error| format!("failed to read existing `{}`: {error}", path.display()))?;
    let parsed: SignedTufRole<TufTargetsRole> = serde_json::from_slice(&raw)
        .map_err(|error| format!("failed to parse existing `{}`: {error}", path.display()))?;
    let valid_signatures = parsed
        .count_valid_signatures(&BTreeMap::from([signer.public_key_entry()]))
        .map_err(|error| {
            format!(
                "failed to check signatures of existing `{}`: {error}",
                path.display()
            )
        })?;
    if valid_signatures == 0 {
        return Err(format!(
            "existing `{}` is not signed by the --key-in key; refusing to sign its entries",
            path.display()
        ));
    }
    parsed
        .signed
        .validate(trust_root_id)
        .map_err(|error| format!("existing `{}` is invalid: {error}", path.display()))?;
    let next_version = parsed.signed.version.checked_add(1).ok_or_else(|| {
        format!(
            "existing `{}` has the highest possible version; no update can follow it",
            path.display()
        )
    })?;
    Ok((parsed.signed.targets, next_version))
}

/// Check that the operator can vouch for the `1.root.json` of an existing repository before it is
/// handed out as the trust anchor for clients.
///
/// The root must be signed by `signer`, or be identical to the copy that `bootstrap_out` already
/// holds outside the repository. A chain of rotated roots is no proof: whoever replaces
/// `1.root.json` can also add their own signature to `2.root.json`.
fn check_existing_root(
    signer: &TufSigningKey,
    root: &TufBootstrapRoot,
    root_bytes: &[u8],
    repo_dir: &Path,
    bootstrap_out: &Path,
) -> AdminResult<()> {
    let valid_signatures = root
        .signed_root
        .count_valid_signatures(&BTreeMap::from([signer.public_key_entry()]))
        .map_err(|error| format!("failed to check signatures of existing 1.root.json: {error}"))?;
    if valid_signatures > 0 {
        return Ok(());
    }
    if let (Ok(repo_path), Ok(copy_path)) =
        (fs::canonicalize(repo_dir), fs::canonicalize(bootstrap_out))
    {
        if !copy_path.starts_with(&repo_path)
            && fs::read(&copy_path).is_ok_and(|copy| copy == root_bytes)
        {
            return Ok(());
        }
    }
    Err(format!(
        "existing `{}` is not signed by the --key-in key and does not match a trusted copy at --bootstrap-out `{}`; if the root key was rotated, put your own copy of the original 1.root.json there first",
        repo_dir.join("1.root.json").display(),
        bootstrap_out.display()
    ))
}

/// Read and check the `1.root.json` that a publication with `--key-in` keeps. Returns its version
/// and its bytes, or `None` if a new root has to be published. Writes nothing.
fn existing_root(
    request: &PublishTufRequest<'_>,
    signer: &TufSigningKey,
    trust_root_id: &StoreTrustRootId,
    now: u64,
) -> AdminResult<Option<(u64, Vec<u8>)>> {
    let existing_root_path = request.repo_dir.join("1.root.json");
    if request.key_in.is_none() || !existing_root_path.exists() {
        return Ok(None);
    }
    let bytes = fs::read(&existing_root_path).map_err(|error| {
        format!(
            "failed to read existing `{}`: {error}",
            existing_root_path.display()
        )
    })?;
    // Clients accept an expired first root only if a newer one replaces it.
    let is_rotated = request.repo_dir.join("2.root.json").exists();
    let parsed = if is_rotated {
        TufBootstrapRoot::from_trusted_json(trust_root_id.clone(), &bytes)
    } else {
        TufBootstrapRoot::from_json_bytes(trust_root_id.clone(), &bytes, now)
    }
    .map_err(|error| format!("existing 1.root.json failed validation: {error}"))?;
    check_existing_root(
        signer,
        &parsed,
        &bytes,
        request.repo_dir,
        request.bootstrap_out,
    )?;
    Ok(Some((parsed.signed_root.signed.version, bytes)))
}

/// Publish a new `1.root.json`, and return its version and its bytes.
fn publish_new_root(
    request: &PublishTufRequest<'_>,
    publisher: &TufRepositoryPublisher,
    signer: &TufSigningKey,
    expires_at: u64,
) -> AdminResult<(u64, Vec<u8>)> {
    let keys = BTreeMap::from([signer.public_key_entry()]);
    let signed_root = publisher
        .publish_initial_root(request.threshold, keys, &[signer], expires_at)
        .map_err(|error| format!("failed to publish initial TUF 1.root.json: {error}"))?;
    let bytes = signed_root
        .to_pretty_json_bytes()
        .map_err(|error| format!("failed to serialize 1.root.json: {error}"))?;
    Ok((signed_root.signed.version, bytes))
}

/// Create a TUF repository with a module, or add the module to an existing one.
pub fn publish_tuf(request: &PublishTufRequest<'_>, json_output: bool) -> AdminResult<()> {
    let trust_root_id = parse_trust_root_id("--trust-root", request.trust_root)?;
    if request.threshold == 0 {
        return Err("--threshold must be >= 1".to_owned());
    }
    if request.threshold > 1 {
        return Err(
            "single-key CLI publish-tuf requires --threshold 1 (use TufRepositoryPublisher API for multi-key quorums)"
                .to_owned(),
        );
    }

    let signer = match request.key_in {
        Some(key_in) => TufSigningKey::from_keypair(1, load_store_keypair("--key-in", key_in)?),
        None => TufSigningKey::generate(1),
    };
    let (manifest, binary_bytes) =
        read_module_source(request.manifest, request.binary, request.target)?;

    let now = now_unix_secs();
    let expires_at = now.saturating_add(request.expires_in_secs.max(60));

    let publisher = TufRepositoryPublisher::new(request.repo_dir, trust_root_id.clone())
        .map_err(|error| format!("failed to initialize TUF repository publisher: {error}"))?;

    // Preserve existing targets and bump metadata version if updating an existing TUF repo with `--key-in`.
    // This runs before anything is written to the repository.
    let existing_targets_path = request.repo_dir.join("targets.json");
    let (mut targets, auto_version) = if request.key_in.is_some() && existing_targets_path.exists()
    {
        load_targets_signed_by(&signer, &existing_targets_path, &trust_root_id)?
    } else {
        (Vec::new(), 1u64)
    };

    let meta_version = request.metadata_version.unwrap_or(auto_version);
    if meta_version == 0 {
        return Err("--metadata-version must be >= 1".to_owned());
    }
    let kept_root = existing_root(request, &signer, &trust_root_id, now)?;
    // The bootstrap file is replaced last, so find out now if that is impossible.
    if fs::symlink_metadata(request.bootstrap_out).is_ok_and(|meta| !meta.is_file()) {
        return Err(format!(
            "--bootstrap-out `{}` is not a regular file",
            request.bootstrap_out.display()
        ));
    }
    let packaged = package_module_tar_gz(&manifest, &binary_bytes, &[])
        .map_err(|error| format!("failed to package module archive: {error}"))?;
    let refuse_target = |error| format!("cannot publish `{}`: {error}", manifest.module_id);
    let target = packaged
        .signed_target(&trust_root_id)
        .map_err(refuse_target)?;
    replace_target(&mut targets, &target);
    let targets_role =
        TufTargetsRole::new(trust_root_id.clone(), meta_version, expires_at, targets);
    targets_role
        .validate(&trust_root_id)
        .map_err(refuse_target)?;

    // The new key replaces the file at `--key-out`, which can hold the only key of the repository.
    // So it is written after all checks and after the artifact, and before the root that names it.
    publisher
        .add_packaged_artifact(&packaged)
        .map_err(|error| format!("failed to write packaged artifact to TUF repo: {error}"))?;
    write_store_keypair(&signer.keypair, request.key_out, request.pubkey_out)?;
    let (root_version, bootstrap_bytes) = match kept_root {
        Some(root) => root,
        None => publish_new_root(request, &publisher, &signer, expires_at)?,
    };
    write_public_file(request.bootstrap_out, &bootstrap_bytes)?;

    let release = publisher
        .publish_metadata(
            meta_version,
            meta_version,
            meta_version,
            targets_role.targets,
            &[&signer],
            expires_at,
        )
        .map_err(|error| format!("failed to publish signed TUF metadata: {error}"))?;

    let out = PublishTufOutput {
        trust_root_id: trust_root_id.as_str(),
        repo_dir: request.repo_dir,
        secret_key_path: request.key_out,
        public_key_path: request.pubkey_out,
        bootstrap_root_path: request.bootstrap_out,
        key_id: signer.key_id,
        public_key_hex: signer.public_key_hex(),
        threshold: request.threshold,
        root_version,
        targets_version: release.targets.signed.version,
        snapshot_version: release.snapshot.signed.version,
        timestamp_version: release.timestamp.signed.version,
        expires_at_unix_secs: expires_at,
        module_id: target.module_id.as_str(),
        publisher_id: target.publisher_id.as_str(),
        version: target.version.to_string(),
        target_triple: target.target_triple.as_str(),
        artifact_digest: target.artifact_digest.as_hex(),
        manifest_sha256: target.manifest_sha256.as_hex(),
        archive_rel_path: target.archive_rel_path.as_str(),
        entrypoint_rel_path: target.entrypoint_rel_path.as_str(),
        targets_sha256: release.targets_sha256.as_hex(),
        snapshot_sha256: release.snapshot_sha256.as_hex(),
        total_targets: release.targets.signed.targets.len(),
    };

    if json_output {
        print_json(&out)?;
    } else {
        print_line(format_args!("Published signed TUF repository:"))?;
        print_line(format_args!("  trust_root      : {}", out.trust_root_id))?;
        print_line(format_args!(
            "  repo_dir        : {}",
            out.repo_dir.display()
        ))?;
        print_line(format_args!(
            "  bootstrap_root  : {}",
            out.bootstrap_root_path.display()
        ))?;
        print_line(format_args!(
            "  module_id       : {}@{}",
            out.module_id, out.version
        ))?;
        print_line(format_args!("  artifact_sha256 : {}", out.artifact_digest))?;
        print_line(format_args!(
            "  role_versions   : root={}, targets={}, snapshot={}, timestamp={}",
            out.root_version, out.targets_version, out.snapshot_version, out.timestamp_version
        ))?;
    }
    Ok(())
}

/// Install a module from a TUF repository, or from its cached copy with `offline`.
pub async fn install_tuf(request: &InstallTufRequest<'_>, json_output: bool) -> AdminResult<()> {
    let trust_root_id = parse_trust_root_id("--trust-root", request.trust_root)?;
    let (context, project_path) = parse_context_scope(request.context)?;

    let grant_store = open_grant_store(request.data_dir, project_path.as_deref())?;
    let policy_epoch = current_policy_epoch(&grant_store)?;

    let store_mgr = StoreManager::new(request.data_dir.to_path_buf(), grant_store);
    let tuf_state = open_tuf_state(&store_mgr, project_path.as_deref())?;

    let now = now_unix_secs();
    let remote = TufRemoteOptions {
        repo_url: request.repo_url,
        bootstrap_root: request.bootstrap_root,
        offline: request.offline,
    };
    let tuf_cfg = tuf_remote_config(trust_root_id, &remote)?;

    let installed = store_mgr
        .install_from_tuf_remote_at(
            &tuf_cfg,
            &tuf_state,
            request.module_id,
            request.version,
            &context,
            policy_epoch,
            request.allow_ungranted,
            now,
        )
        .await
        .map_err(|error| format!("TUF module install failed: {error}"))?;
    let out = InstallOutput::from(installed);

    if json_output {
        print_json(&out)?;
    } else {
        print_line(format_args!("Installed TUF-verified confined module:"))?;
        out.print_details()?;
    }
    Ok(())
}
