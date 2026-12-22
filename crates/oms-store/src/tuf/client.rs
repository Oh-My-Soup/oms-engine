//! HTTP(S) and offline TUF client that downloads and verifies the metadata chain.

use std::time::Duration;

use oms_contracts::{ArtifactDigest, ContentDigest, TargetTriple};
use oms_platform_fs_safe::ExtractLimits;
use oms_store_kernel::{Digest256, StoreKernelError, TargetsMeta, TufVerifierState};
use url::Url;

use super::{
    catalog::{VerifiedTufCatalog, VerifiedTufTargetArtifact},
    kernel_checks::{
        artifact_digest_to_kernel, validate_archive_with_kernel, validate_relative_path_with_kernel,
    },
    remote_config::{TufRemoteStoreConfig, validate_tuf_http_repository_url},
    roles::{TufRootRole, TufSnapshotRole, TufTargetsRole, TufTimestampRole},
    signed_role::{SignedTufRole, TufRoleKind, parse_tuf_json},
    state_store::TufStateStore,
};
use crate::{clock::now_unix_secs, error::StoreError};

/// Default maximum compressed `.tar.gz` artifact size fetched over TUF (`256 MiB`).
pub const DEFAULT_TUF_MAX_ARCHIVE_BYTES: usize = 256 * 1024 * 1024;

/// Maximum sequential `N -> N+1` root rotations processed in a single sync cycle.
pub const MAX_TUF_ROOT_ROTATIONS: usize = 64;

/// Fail-closed HTTP(S) and offline TUF client wired directly to
/// `oms_store_kernel::TufVerifierState` and [`TufStateStore`].
#[derive(Debug, Clone)]
pub struct TufRemoteClient {
    config: TufRemoteStoreConfig,
    state_store: TufStateStore,
    http_client: reqwest::Client,
    max_archive_bytes: usize,
    extract_limits: ExtractLimits,
}

impl TufRemoteClient {
    /// Construct a new `TufRemoteClient` with redirects unconditionally disabled (`Policy::none()`).
    pub fn new(
        config: TufRemoteStoreConfig,
        state_store: TufStateStore,
    ) -> Result<Self, StoreError> {
        let _ = validate_tuf_http_repository_url(&config.repository_url)?;
        let http_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_millis(config.request_timeout_ms))
            .build()
            .map_err(|error| StoreError::TufTransport {
                url: config.repository_url.clone(),
                reason: format!("failed to build HTTP client: {error}"),
            })?;

        let extract_limits = ExtractLimits {
            max_entries: 4096,
            max_file_bytes: 128 * 1024 * 1024,
            max_total_bytes: 256 * 1024 * 1024,
            max_path_depth: 32,
            max_path_bytes: 1024,
            allow_executable_files: true,
            extra_reserved_names: Vec::new(),
        };

        Ok(Self {
            config,
            state_store,
            http_client,
            max_archive_bytes: DEFAULT_TUF_MAX_ARCHIVE_BYTES,
            extract_limits,
        })
    }

    /// Override maximum allowed `.tar.gz` download size.
    pub fn with_max_archive_bytes(mut self, max_archive_bytes: usize) -> Self {
        self.max_archive_bytes = max_archive_bytes;
        self
    }

    /// Override extraction budget limits verified via `oms_store_kernel::ArchiveBudget`.
    pub fn with_extract_limits(mut self, limits: ExtractLimits) -> Self {
        self.extract_limits = limits;
        self
    }

    /// Reference to the underlying [`TufRemoteStoreConfig`].
    pub fn config(&self) -> &TufRemoteStoreConfig {
        &self.config
    }

    /// Reference to the backing [`TufStateStore`].
    pub fn state_store(&self) -> &TufStateStore {
        &self.state_store
    }

    /// Synchronize and verify the TUF metadata chain (`root -> timestamp -> snapshot -> targets`)
    /// at current wall-clock time without downloading target archives.
    pub async fn sync_verified_targets(&self) -> Result<VerifiedTufCatalog, StoreError> {
        self.sync_verified_targets_at(now_unix_secs()).await
    }

    /// Synchronize and verify the TUF metadata chain (`root -> timestamp -> snapshot -> targets`)
    /// at an explicit `now_unix_secs` timestamp.
    pub async fn sync_verified_targets_at(
        &self,
        now_unix_secs: u64,
    ) -> Result<VerifiedTufCatalog, StoreError> {
        let chain = self.fetch_and_verify_metadata_chain(now_unix_secs).await?;

        // Exercise `verify_targets_and_activate` on a cloned state against the targets metadata
        // version, freshness, mix-and-match, rollback, and threshold signature invariants.
        let probe_digest = match chain.signed_targets.signed.targets.first() {
            Some(first) => artifact_digest_to_kernel(&first.artifact_digest)?,
            None => Digest256::zero(),
        };
        let mut probe_verifier = chain.verifier.clone();
        let _ = probe_verifier.verify_targets_and_activate(
            TargetsMeta {
                version: chain.signed_targets.signed.version,
                expires_at: chain.signed_targets.signed.expires_at_unix_secs,
                target_digest: probe_digest,
            },
            probe_digest,
            chain.valid_targets_sigs,
            now_unix_secs,
        )?;

        Ok(VerifiedTufCatalog {
            current_root: chain.current_root,
            timestamp: chain.signed_timestamp,
            snapshot: chain.signed_snapshot,
            targets: chain.signed_targets,
        })
    }

    /// Run the full TUF update + artifact download + digest + `ArchiveBudget` verification
    /// pipeline at current wall-clock time.
    pub async fn fetch_and_verify_target(
        &self,
        module_id: &str,
        version: Option<&str>,
        target_triple: &TargetTriple,
    ) -> Result<VerifiedTufTargetArtifact, StoreError> {
        self.fetch_and_verify_target_at(module_id, version, target_triple, now_unix_secs())
            .await
    }

    /// Run the full TUF update + artifact download + digest + `ArchiveBudget` verification
    /// pipeline at an explicit `now_unix_secs` timestamp.
    pub async fn fetch_and_verify_target_at(
        &self,
        module_id: &str,
        version: Option<&str>,
        target_triple: &TargetTriple,
        now_unix_secs: u64,
    ) -> Result<VerifiedTufTargetArtifact, StoreError> {
        let mut chain = self.fetch_and_verify_metadata_chain(now_unix_secs).await?;

        // Check targets metadata version/rollback/expiry/signatures BEFORE resolving or
        // downloading potentially large `.tar.gz` archives so rollbacks & weak quorums fail
        // closed immediately even if target lists changed between versions.
        let precheck_digest = Digest256::zero();
        let mut precheck_verifier = chain.verifier.clone();
        let _ = precheck_verifier.verify_targets_and_activate(
            TargetsMeta {
                version: chain.signed_targets.signed.version,
                expires_at: chain.signed_targets.signed.expires_at_unix_secs,
                target_digest: precheck_digest,
            },
            precheck_digest,
            chain.valid_targets_sigs,
            now_unix_secs,
        )?;

        let target = chain
            .signed_targets
            .signed
            .resolve_target(module_id, version, target_triple)?
            .clone();

        // Validate relative archive path via `oms-store-kernel` prior to download.
        let _ = validate_relative_path_with_kernel(target.archive_rel_path.as_str(), &[])?;

        let archive_bytes = if self.config.offline {
            self.state_store
                .load_cached_artifact(&self.config.trust_root_id, &target.artifact_digest)?
                .ok_or_else(|| {
                    StoreError::TufMetadataInvalid(format!(
                        "offline mode requested, but artifact '{}' ({}) is not cached in TufStateStore",
                        target.module_id, target.artifact_digest
                    ))
                })?
        } else {
            let artifact_url = self.config.endpoint_url(target.archive_rel_path.as_str())?;
            self.http_get_bounded(&artifact_url, self.max_archive_bytes)
                .await?
        };

        let computed_digest = ArtifactDigest::sha256_of(&archive_bytes);
        let computed_kernel_digest = artifact_digest_to_kernel(&computed_digest)?;
        let targets_meta = chain
            .signed_targets
            .signed
            .to_kernel_targets_meta(&target.artifact_digest)?;

        // Authoritative Verus-verified TUF Targets + Artifact Digest activation check!
        let activated_receipt = chain.verifier.verify_targets_and_activate(
            targets_meta,
            computed_kernel_digest,
            chain.valid_targets_sigs,
            now_unix_secs,
        )?;

        // Pre-extraction Verus-verified lexical archive path & budget validation!
        let archive_budget = validate_archive_with_kernel(&archive_bytes, &self.extract_limits)?;

        // Persist updated monotonic high-water marks + raw verified metadata + cached artifact
        // atomically to `tuf_state.sqlite`.
        if !self.config.offline {
            self.state_store.persist_verified_metadata(
                &self.config.trust_root_id,
                &chain.verifier,
                &chain.timestamp_raw_json,
                &chain.snapshot_raw_json,
                &chain.targets_raw_json,
                now_unix_secs,
            )?;
            self.state_store.cache_verified_artifact(
                &self.config.trust_root_id,
                &target.artifact_digest,
                &archive_bytes,
                now_unix_secs,
            )?;
        }

        Ok(VerifiedTufTargetArtifact {
            target,
            archive_bytes,
            activated_receipt,
            archive_budget,
            current_root_version: chain.current_root.signed.version,
        })
    }

    async fn fetch_and_verify_metadata_chain(
        &self,
        now_unix_secs: u64,
    ) -> Result<VerifiedMetadataChain, StoreError> {
        let persisted = self
            .state_store
            .ensure_bootstrapped(&self.config.bootstrap_root, now_unix_secs)?;
        let (mut verifier, mut current_root) = self
            .state_store
            .reconstruct_verifier_state(&self.config.trust_root_id)?;

        let (timestamp_raw_json, snapshot_raw_json, targets_raw_json) =
            if self.config.offline {
                let ts_raw = persisted.cached_timestamp_json.ok_or_else(|| {
                    StoreError::TufMetadataInvalid(
                    "offline mode requested, but no cached timestamp.json exists in TufStateStore"
                        .to_owned(),
                )
                })?;
                let snap_raw = persisted.cached_snapshot_json.ok_or_else(|| {
                    StoreError::TufMetadataInvalid(
                    "offline mode requested, but no cached snapshot.json exists in TufStateStore"
                        .to_owned(),
                )
                })?;
                let targets_raw = persisted.cached_targets_json.ok_or_else(|| {
                    StoreError::TufMetadataInvalid(
                    "offline mode requested, but no cached targets.json exists in TufStateStore"
                        .to_owned(),
                )
                })?;
                (ts_raw, snap_raw, targets_raw)
            } else {
                // Step 1: Sequential `N+1.root.json` rotations (checked by both old-root and new-root
                // threshold quorums via `TufVerifierState::apply_root_rotation`).
                for _ in 0..MAX_TUF_ROOT_ROTATIONS {
                    let next_version = current_root.signed.version.checked_add(1).ok_or(
                        StoreError::StoreKernel(StoreKernelError::RootVersionOverflow),
                    )?;
                    let rel = format!("{next_version}.root.json");
                    let url = self.config.endpoint_url(&rel)?;
                    let Some(raw_bytes) = self
                        .http_get_optional_bounded(&url, self.config.max_metadata_bytes)
                        .await?
                    else {
                        break;
                    };

                    let candidate_root: SignedTufRole<TufRootRole> =
                        parse_tuf_json(&raw_bytes, &rel)?;
                    if candidate_root.signed.store_trust_root_id != self.config.trust_root_id {
                        return Err(StoreError::TufMetadataInvalid(format!(
                            "rotated root '{rel}' trust_root_id '{}' does not match '{}'",
                            candidate_root.signed.store_trust_root_id, self.config.trust_root_id
                        )));
                    }

                    let old_root_keys = current_root
                        .signed
                        .authorized_keys_for_role(TufRoleKind::Root)?;
                    let valid_old_sigs = candidate_root.count_valid_signatures(&old_root_keys)?;

                    // Validate new root key material before counting new-root signatures; if key count
                    // or distinctness is malformed, feed into `apply_root_rotation` so `oms-store-kernel`
                    // returns the exact `StoreKernelError`.
                    let candidate_kernel_meta = candidate_root.signed.to_kernel_root_meta();
                    if !candidate_kernel_meta.is_well_formed() {
                        verifier.apply_root_rotation(
                            candidate_kernel_meta.clone(),
                            valid_old_sigs,
                            0,
                            now_unix_secs,
                        )?;
                    }
                    candidate_root.signed.validate()?;

                    let new_root_keys = candidate_root
                        .signed
                        .authorized_keys_for_role(TufRoleKind::Root)?;
                    let valid_new_sigs = candidate_root.count_valid_signatures(&new_root_keys)?;

                    verifier.apply_root_rotation(
                        candidate_kernel_meta,
                        valid_old_sigs,
                        valid_new_sigs,
                        now_unix_secs,
                    )?;

                    self.state_store.persist_rotated_root(
                        &self.config.trust_root_id,
                        &candidate_root,
                        now_unix_secs,
                    )?;
                    current_root = candidate_root;
                }

                let ts_url = self.config.endpoint_url("timestamp.json")?;
                let ts_bytes = self
                    .http_get_bounded(&ts_url, self.config.max_metadata_bytes)
                    .await?;
                let ts_str = bytes_to_utf8(ts_bytes, "timestamp.json")?;

                // Authenticate `timestamp.json` BEFORE fetching `snapshot.json` or `targets.json`!
                let prelim_ts: SignedTufRole<TufTimestampRole> =
                    parse_tuf_json(ts_str.as_bytes(), "timestamp.json")?;
                prelim_ts.signed.validate(&self.config.trust_root_id)?;
                let ts_keys = current_root
                    .signed
                    .authorized_keys_for_role(TufRoleKind::Timestamp)?;
                let prelim_ts_sigs = prelim_ts.count_valid_signatures(&ts_keys)?;
                let mut prelim_verifier = verifier.clone();
                prelim_verifier.verify_timestamp(
                    prelim_ts.signed.to_kernel_timestamp_meta(),
                    prelim_ts_sigs,
                    now_unix_secs,
                )?;

                let snap_url = self.config.endpoint_url("snapshot.json")?;
                let snap_bytes = self
                    .http_get_bounded(&snap_url, self.config.max_metadata_bytes)
                    .await?;
                let snap_str = bytes_to_utf8(snap_bytes, "snapshot.json")?;

                let targets_url = self.config.endpoint_url("targets.json")?;
                let targets_bytes = self
                    .http_get_bounded(&targets_url, self.config.max_metadata_bytes)
                    .await?;
                let targets_str = bytes_to_utf8(targets_bytes, "targets.json")?;

                (ts_str, snap_str, targets_str)
            };

        // Step 2: Verify Timestamp role via `TufVerifierState::verify_timestamp`.
        let signed_timestamp: SignedTufRole<TufTimestampRole> =
            parse_tuf_json(timestamp_raw_json.as_bytes(), "timestamp.json")?;
        signed_timestamp
            .signed
            .validate(&self.config.trust_root_id)?;
        let ts_keys = current_root
            .signed
            .authorized_keys_for_role(TufRoleKind::Timestamp)?;
        let valid_ts_sigs = signed_timestamp.count_valid_signatures(&ts_keys)?;
        verifier.verify_timestamp(
            signed_timestamp.signed.to_kernel_timestamp_meta(),
            valid_ts_sigs,
            now_unix_secs,
        )?;

        // Step 3: Verify Snapshot role via `TufVerifierState::verify_snapshot` + SHA-256 binding.
        let signed_snapshot: SignedTufRole<TufSnapshotRole> =
            parse_tuf_json(snapshot_raw_json.as_bytes(), "snapshot.json")?;
        signed_snapshot
            .signed
            .validate(&self.config.trust_root_id)?;
        let snap_keys = current_root
            .signed
            .authorized_keys_for_role(TufRoleKind::Snapshot)?;
        let valid_snap_sigs = signed_snapshot.count_valid_signatures(&snap_keys)?;
        verifier.verify_snapshot(
            signed_snapshot.signed.to_kernel_snapshot_meta(),
            valid_snap_sigs,
            now_unix_secs,
        )?;

        let actual_snap_sha256 = ContentDigest::sha256_of(snapshot_raw_json.as_bytes());
        if actual_snap_sha256 != signed_timestamp.signed.snapshot_sha256 {
            return Err(StoreError::DigestMismatch {
                subject: "TUF snapshot.json".to_owned(),
                expected: signed_timestamp.signed.snapshot_sha256.as_hex().to_owned(),
                actual: actual_snap_sha256.as_hex().to_owned(),
            });
        }

        // Step 4: Parse & validate `targets.json` + SHA-256 binding against `snapshot.json`.
        let signed_targets: SignedTufRole<TufTargetsRole> =
            parse_tuf_json(targets_raw_json.as_bytes(), "targets.json")?;
        signed_targets.signed.validate(&self.config.trust_root_id)?;
        let targets_keys = current_root
            .signed
            .authorized_keys_for_role(TufRoleKind::Targets)?;
        let valid_targets_sigs = signed_targets.count_valid_signatures(&targets_keys)?;

        // If `targets.version != snapshot.targets_version`, defer directly to
        // `TufVerifierState::verify_targets_and_activate` so `StoreKernelError::TargetsVersionMismatch`
        // is surfaced; otherwise enforce raw SHA-256 equality with `snapshot.targets_sha256`.
        if signed_targets.signed.version == signed_snapshot.signed.targets_version {
            let actual_targets_sha256 = ContentDigest::sha256_of(targets_raw_json.as_bytes());
            if actual_targets_sha256 != signed_snapshot.signed.targets_sha256 {
                return Err(StoreError::DigestMismatch {
                    subject: "TUF targets.json".to_owned(),
                    expected: signed_snapshot.signed.targets_sha256.as_hex().to_owned(),
                    actual: actual_targets_sha256.as_hex().to_owned(),
                });
            }
        }

        Ok(VerifiedMetadataChain {
            verifier,
            current_root,
            signed_timestamp,
            signed_snapshot,
            signed_targets,
            valid_targets_sigs,
            timestamp_raw_json,
            snapshot_raw_json,
            targets_raw_json,
        })
    }

    async fn http_get_optional_bounded(
        &self,
        url: &Url,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let resp = self
            .http_client
            .get(url.clone())
            .send()
            .await
            .map_err(|error| StoreError::TufTransport {
                url: url.to_string(),
                reason: format!("HTTP GET failed: {error}"),
            })?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(StoreError::TufTransport {
                url: url.to_string(),
                reason: format!("unexpected HTTP status {}", resp.status()),
            });
        }

        let bytes = read_response_bounded(resp, url, max_bytes).await?;
        Ok(Some(bytes))
    }

    async fn http_get_bounded(&self, url: &Url, max_bytes: usize) -> Result<Vec<u8>, StoreError> {
        let resp = self
            .http_client
            .get(url.clone())
            .send()
            .await
            .map_err(|error| StoreError::TufTransport {
                url: url.to_string(),
                reason: format!("HTTP GET failed: {error}"),
            })?;

        if !resp.status().is_success() {
            return Err(StoreError::TufTransport {
                url: url.to_string(),
                reason: format!("unexpected HTTP status {}", resp.status()),
            });
        }

        read_response_bounded(resp, url, max_bytes).await
    }
}

struct VerifiedMetadataChain {
    verifier: TufVerifierState,
    current_root: SignedTufRole<TufRootRole>,
    signed_timestamp: SignedTufRole<TufTimestampRole>,
    signed_snapshot: SignedTufRole<TufSnapshotRole>,
    signed_targets: SignedTufRole<TufTargetsRole>,
    valid_targets_sigs: u64,
    timestamp_raw_json: String,
    snapshot_raw_json: String,
    targets_raw_json: String,
}

async fn read_response_bounded(
    mut resp: reqwest::Response,
    url: &Url,
    max_bytes: usize,
) -> Result<Vec<u8>, StoreError> {
    if let Some(content_len) = resp.content_length() {
        if content_len > max_bytes as u64 {
            return Err(StoreError::TufTransport {
                url: url.to_string(),
                reason: format!(
                    "Content-Length {content_len} exceeds maximum allowed {max_bytes} bytes"
                ),
            });
        }
    }

    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|error| StoreError::TufTransport {
            url: url.to_string(),
            reason: format!("error reading HTTP response stream: {error}"),
        })?
    {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(StoreError::TufTransport {
                url: url.to_string(),
                reason: format!("response body exceeds maximum allowed {max_bytes} bytes"),
            });
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn bytes_to_utf8(bytes: Vec<u8>, label: &str) -> Result<String, StoreError> {
    String::from_utf8(bytes).map_err(|error| {
        StoreError::TufMetadataInvalid(format!(
            "TUF metadata '{label}' is not valid UTF-8: {error}"
        ))
    })
}
