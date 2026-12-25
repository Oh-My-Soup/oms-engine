//! HTTP(S) and offline TUF client that downloads and verifies the metadata chain.

use std::time::Duration;

use oms_contracts::{ArtifactDigest, ContentDigest, TargetTriple};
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
use crate::{
    archive_limits::{MAX_ARCHIVE_BYTES, extract_limits},
    error::StoreError,
    http_download::{self, ARCHIVE_DOWNLOAD_TIMEOUT, with_causes},
    trust::{SignedTargetEntry, find_pinned_target},
};

/// Maximum sequential `N -> N+1` root rotations processed in a single sync cycle.
const MAX_TUF_ROOT_ROTATIONS: usize = 64;

/// Fail-closed HTTP(S) and offline TUF client wired directly to
/// `oms_store_kernel::TufVerifierState` and [`TufStateStore`].
#[derive(Debug, Clone)]
pub struct TufRemoteClient {
    config: TufRemoteStoreConfig,
    state_store: TufStateStore,
    http_client: reqwest::Client,
}

impl TufRemoteClient {
    /// Construct a new `TufRemoteClient` with redirects unconditionally disabled (`Policy::none()`).
    pub fn new(
        config: TufRemoteStoreConfig,
        state_store: TufStateStore,
    ) -> Result<Self, StoreError> {
        let _ = validate_tuf_http_repository_url(&config.repository_url)?;
        let http_client = http_download::client(Duration::from_millis(config.request_timeout_ms))
            .map_err(|reason| StoreError::TufTransport {
            url: config.repository_url.clone(),
            reason,
        })?;
        Ok(Self {
            config,
            state_store,
            http_client,
        })
    }

    /// Synchronize and verify the TUF metadata chain (`root -> timestamp -> snapshot -> targets`)
    /// at an explicit `now_unix_secs` timestamp.
    pub async fn sync_verified_targets_at(
        &self,
        now_unix_secs: u64,
    ) -> Result<VerifiedTufCatalog, StoreError> {
        let chain = self.fetch_and_verify_metadata_chain(now_unix_secs).await?;
        Ok(VerifiedTufCatalog {
            current_root: chain.current_root,
            timestamp: chain.signed_timestamp,
            snapshot: chain.signed_snapshot,
            targets: chain.signed_targets,
        })
    }

    /// Run the full TUF update + artifact download + digest + `ArchiveBudget` verification
    /// pipeline at an explicit `now_unix_secs` timestamp.
    pub(crate) async fn fetch_and_verify_target_at(
        &self,
        module_id: &str,
        version: Option<&str>,
        target_triple: &TargetTriple,
        now_unix_secs: u64,
    ) -> Result<VerifiedTufTargetArtifact, StoreError> {
        // This also checks and records `targets.json` BEFORE resolving or downloading potentially
        // large `.tar.gz` archives, so rollbacks & weak quorums fail closed immediately.
        let chain = self.fetch_and_verify_metadata_chain(now_unix_secs).await?;
        let target = chain
            .signed_targets
            .signed
            .resolve_target(module_id, version, target_triple)?
            .clone();
        self.fetch_and_verify_selected_target(chain, target).await
    }

    /// Run the full TUF update + artifact download + digest + `ArchiveBudget` verification
    /// pipeline pinned to the exact previously resolved [`SignedTargetEntry`].
    pub(crate) async fn fetch_and_verify_pinned_target_at(
        &self,
        expected_target: &SignedTargetEntry,
        now_unix_secs: u64,
    ) -> Result<VerifiedTufTargetArtifact, StoreError> {
        let chain = self.fetch_and_verify_metadata_chain(now_unix_secs).await?;
        let target =
            find_pinned_target(&chain.signed_targets.signed.targets, expected_target)?.clone();
        self.fetch_and_verify_selected_target(chain, target).await
    }

    async fn fetch_and_verify_selected_target(
        &self,
        mut chain: VerifiedMetadataChain,
        target: SignedTargetEntry,
    ) -> Result<VerifiedTufTargetArtifact, StoreError> {
        let now_unix_secs = chain.checked_at_unix_secs;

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
            self.http_get(&artifact_url, ARCHIVE_DOWNLOAD_TIMEOUT, MAX_ARCHIVE_BYTES)
                .await?
        };

        let computed_digest = ArtifactDigest::sha256_of(&archive_bytes);
        let computed_kernel_digest = artifact_digest_to_kernel(&computed_digest)?;
        let targets_meta = chain
            .signed_targets
            .signed
            .to_kernel_targets_meta(&target.artifact_digest)?;

        // Authoritative Verus-verified TUF Targets + Artifact Digest activation check!
        let _ = chain.verifier.verify_targets_and_activate(
            targets_meta,
            computed_kernel_digest,
            chain.valid_targets_sigs,
            now_unix_secs,
        )?;

        // Pre-extraction Verus-verified lexical archive path & budget validation!
        validate_archive_with_kernel(&archive_bytes, &extract_limits())?;

        // Cache the artifact for offline mode. The metadata was recorded when it verified.
        if !self.config.offline {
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
        })
    }

    /// Verify the whole metadata chain and record its versions, before any artifact is fetched.
    ///
    /// Expiry is checked against `now_unix_secs`, or against the latest time at which a chain of
    /// this repository was accepted if that is later.
    async fn fetch_and_verify_metadata_chain(
        &self,
        now_unix_secs: u64,
    ) -> Result<VerifiedMetadataChain, StoreError> {
        let persisted = self
            .state_store
            .ensure_bootstrapped(&self.config.bootstrap_root, now_unix_secs)?;
        let now_unix_secs = now_unix_secs.max(persisted.trusted_time_unix_secs);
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
                // threshold quorums via `TufVerifierState::apply_root_rotation`). A root on the way
                // may have expired since it was replaced, so expiry is not checked here (time 0).
                // `verify_timestamp` below checks it for the newest root.
                for _ in 0..MAX_TUF_ROOT_ROTATIONS {
                    let next_version = current_root.signed.version.checked_add(1).ok_or(
                        StoreError::StoreKernel(StoreKernelError::RootVersionOverflow),
                    )?;
                    let rel = format!("{next_version}.root.json");
                    let url = self.config.endpoint_url(&rel)?;
                    let Some(raw_bytes) = self.http_get_metadata_if_present(&url).await? else {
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
                    // Whoever serves the repository chooses the size of this document. It is only
                    // checked further, which takes longer, if the known root vouches for it.
                    if valid_old_sigs < current_root.signed.threshold {
                        return Err(StoreError::StoreKernel(
                            StoreKernelError::InsufficientOldRootSignatures,
                        ));
                    }

                    // Validate new root key material before counting new-root signatures; if key count
                    // or distinctness is malformed, feed into `apply_root_rotation` so `oms-store-kernel`
                    // returns the exact `StoreKernelError`.
                    let candidate_kernel_meta = candidate_root.signed.to_kernel_root_meta();
                    if !candidate_kernel_meta.is_well_formed() {
                        verifier.apply_root_rotation(
                            candidate_kernel_meta.clone(),
                            valid_old_sigs,
                            0,
                            0,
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
                        0,
                    )?;

                    self.state_store.persist_rotated_root(
                        &self.config.trust_root_id,
                        &candidate_root,
                        now_unix_secs,
                    )?;
                    current_root = candidate_root;
                }

                let ts_url = self.config.endpoint_url("timestamp.json")?;
                let ts_bytes = self.http_get_metadata(&ts_url).await?;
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
                let snap_bytes = self.http_get_metadata(&snap_url).await?;
                let snap_str = bytes_to_utf8(snap_bytes, "snapshot.json")?;

                let targets_url = self.config.endpoint_url("targets.json")?;
                let targets_bytes = self.http_get_metadata(&targets_url).await?;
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

        // Step 5: Check the version, freshness, rollback and signature rules of `targets.json`.
        // No artifact is involved yet, so both digests are the same placeholder.
        let placeholder_digest = Digest256::zero();
        let _ = verifier.verify_targets_and_activate(
            TargetsMeta {
                version: signed_targets.signed.version,
                expires_at: signed_targets.signed.expires_at_unix_secs,
                target_digest: placeholder_digest,
            },
            placeholder_digest,
            valid_targets_sigs,
            now_unix_secs,
        )?;

        // Step 6: Record the accepted versions now. A later failure, for example of the artifact
        // download, must not let the repository go back to older metadata.
        if self.config.offline {
            self.state_store
                .record_trusted_time(&self.config.trust_root_id, now_unix_secs)?;
        } else {
            self.state_store.persist_verified_metadata(
                &self.config.trust_root_id,
                &verifier,
                &timestamp_raw_json,
                &snapshot_raw_json,
                &targets_raw_json,
                now_unix_secs,
            )?;
        }

        Ok(VerifiedMetadataChain {
            verifier,
            current_root,
            signed_timestamp,
            signed_snapshot,
            signed_targets,
            valid_targets_sigs,
            checked_at_unix_secs: now_unix_secs,
        })
    }

    async fn http_get_metadata(&self, url: &Url) -> Result<Vec<u8>, StoreError> {
        let deadline = Duration::from_millis(self.config.request_timeout_ms);
        self.http_get(url, deadline, self.config.max_metadata_bytes)
            .await
    }

    /// Like [`Self::http_get_metadata`], but `None` if the server does not have the file.
    async fn http_get_metadata_if_present(&self, url: &Url) -> Result<Option<Vec<u8>>, StoreError> {
        let deadline = Duration::from_millis(self.config.request_timeout_ms);
        self.http_get_if_present(url, deadline, self.config.max_metadata_bytes)
            .await
    }

    async fn http_get(
        &self,
        url: &Url,
        deadline: Duration,
        max_bytes: usize,
    ) -> Result<Vec<u8>, StoreError> {
        self.http_get_if_present(url, deadline, max_bytes)
            .await?
            .ok_or_else(|| StoreError::TufTransport {
                url: url.to_string(),
                reason: format!("unexpected HTTP status {}", reqwest::StatusCode::NOT_FOUND),
            })
    }

    async fn http_get_if_present(
        &self,
        url: &Url,
        deadline: Duration,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let failure = |reason: String| StoreError::TufTransport {
            url: url.to_string(),
            reason,
        };
        let response = self
            .http_client
            .get(url.clone())
            .timeout(deadline)
            .send()
            .await
            .map_err(|error| failure(format!("HTTP GET failed: {}", with_causes(&error))))?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !response.status().is_success() {
            return Err(failure(format!(
                "unexpected HTTP status {}",
                response.status()
            )));
        }
        http_download::read_bounded(response, max_bytes)
            .await
            .map(Some)
            .map_err(failure)
    }
}

struct VerifiedMetadataChain {
    verifier: TufVerifierState,
    current_root: SignedTufRole<TufRootRole>,
    signed_timestamp: SignedTufRole<TufTimestampRole>,
    signed_snapshot: SignedTufRole<TufSnapshotRole>,
    signed_targets: SignedTufRole<TufTargetsRole>,
    valid_targets_sigs: u64,
    checked_at_unix_secs: u64,
}

fn bytes_to_utf8(bytes: Vec<u8>, label: &str) -> Result<String, StoreError> {
    String::from_utf8(bytes).map_err(|error| {
        StoreError::TufMetadataInvalid(format!(
            "TUF metadata '{label}' is not valid UTF-8: {error}"
        ))
    })
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, fs, path::PathBuf};

    use oms_contracts::StoreTrustRootId;
    use tempfile::TempDir;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        task::JoinHandle,
        time::sleep,
    };

    use super::*;
    use crate::{
        marketplace::import_legacy_marketplace_plugin,
        trust::current_target_triple,
        tuf::{TufBootstrapRoot, TufRepositoryPublisher, TufSigningKey},
    };

    const NOW: u64 = 1_800_000_000;
    const EXPIRES_AT: u64 = NOW + 1000;
    const MODULE_ID: &str = "notes";

    /// Pauses during the download of an archive.
    const PAUSES: u32 = 4;
    const PAUSE: Duration = Duration::from_secs(1);

    /// A repository with one module, a server for it, and a client that trusts its first root.
    struct TestRepository {
        client: TufRemoteClient,
        repo_dir: PathBuf,
        trust_root_id: StoreTrustRootId,
        server: JoinHandle<()>,
        /// Dropped last: Windows does not delete a database that is still open.
        _root: TempDir,
    }

    impl TestRepository {
        async fn start(request_timeout: Duration) -> Self {
            let root = TempDir::new().unwrap();
            let plugin_dir = root.path().join("plugin");
            fs::create_dir(&plugin_dir).unwrap();
            fs::write(
                plugin_dir.join("oms-plugin.json"),
                format!(r#"{{"name": "{MODULE_ID}", "version": "1.0.0"}}"#),
            )
            .unwrap();
            let plugin = import_legacy_marketplace_plugin(&plugin_dir).unwrap();

            let repo_dir = root.path().join("repo");
            let trust_root_id = StoreTrustRootId::new("root").unwrap();
            let key = TufSigningKey::generate(1);
            let publisher = TufRepositoryPublisher::new(&repo_dir, trust_root_id.clone()).unwrap();
            let first_root = publisher
                .publish_initial_root(
                    1,
                    BTreeMap::from([key.public_key_entry()]),
                    &[&key],
                    EXPIRES_AT,
                )
                .unwrap();
            let target = publisher
                .add_packaged_artifact(&plugin.packaged_artifact)
                .unwrap();
            publisher
                .publish_metadata(1, 1, 1, vec![target], &[&key], EXPIRES_AT)
                .unwrap();

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut config = TufRemoteStoreConfig::new(
                trust_root_id.clone(),
                format!("http://{}/", listener.local_addr().unwrap()),
                TufBootstrapRoot::from_signed_root(trust_root_id.clone(), first_root, NOW).unwrap(),
            )
            .unwrap();
            config.request_timeout_ms = u64::try_from(request_timeout.as_millis()).unwrap();
            let state = TufStateStore::open(root.path().join("state/tuf_state.sqlite")).unwrap();
            let served_dir = repo_dir.clone();
            Self {
                client: TufRemoteClient::new(config, state).unwrap(),
                repo_dir,
                trust_root_id,
                server: tokio::spawn(async move {
                    while let Ok((socket, _)) = listener.accept().await {
                        serve_file(socket, &served_dir).await;
                    }
                }),
                _root: root,
            }
        }
    }

    impl Drop for TestRepository {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    /// Answer one request. An archive is sent in parts with a pause before each of them.
    async fn serve_file(mut socket: TcpStream, dir: &std::path::Path) {
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(socket.read_u8().await.unwrap());
        }
        let request = String::from_utf8(request).unwrap();
        let path = request.split(' ').nth(1).unwrap().trim_start_matches('/');
        let Ok(body) = fs::read(dir.join(path)) else {
            socket
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            return;
        };
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        socket.write_all(header.as_bytes()).await.unwrap();
        if path.starts_with("artifacts/") {
            for part in body.chunks(body.len().div_ceil(PAUSES as usize)) {
                sleep(PAUSE).await;
                socket.write_all(part).await.unwrap();
            }
        } else {
            socket.write_all(&body).await.unwrap();
        }
    }

    #[tokio::test]
    async fn an_archive_may_take_longer_than_the_deadline_for_metadata() {
        let request_timeout = PAUSE.saturating_mul(3);
        assert!(PAUSE.saturating_mul(PAUSES) > request_timeout);
        let repository = TestRepository::start(request_timeout).await;
        let artifact = repository
            .client
            .fetch_and_verify_target_at(MODULE_ID, None, &current_target_triple(), NOW)
            .await
            .unwrap();
        assert_eq!(
            ArtifactDigest::sha256_of(&artifact.archive_bytes),
            artifact.target.artifact_digest
        );
    }

    #[tokio::test]
    async fn a_root_without_the_old_signatures_is_not_examined_further() {
        let repository = TestRepository::start(Duration::from_secs(30)).await;
        // The key list is malformed too. Checking a long one takes hours.
        let stranger = TufSigningKey::generate(1);
        let mut root = TufRootRole::new(
            repository.trust_root_id.clone(),
            2,
            1,
            EXPIRES_AT,
            BTreeMap::from([stranger.public_key_entry()]),
        );
        root.role_keys.insert(TufRoleKind::Root, vec![1, 1]);
        fs::write(
            repository.repo_dir.join("2.root.json"),
            SignedTufRole::sign(root, &[&stranger])
                .unwrap()
                .to_pretty_json_bytes()
                .unwrap(),
        )
        .unwrap();
        let result = repository.client.sync_verified_targets_at(NOW).await;
        assert!(
            matches!(
                result,
                Err(StoreError::StoreKernel(
                    StoreKernelError::InsufficientOldRootSignatures
                ))
            ),
            "{result:?}"
        );
    }
}
