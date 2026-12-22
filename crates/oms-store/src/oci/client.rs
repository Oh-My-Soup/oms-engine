//! Downloads an OCI module and verifies it against its authentication anchor.

use std::time::Duration;

use oms_contracts::{ArtifactDigest, ContentDigest, TargetTriple};
use url::Url;

use super::{
    attestation::OciAuthAnchor,
    image_manifest::{
        OCI_IMAGE_MANIFEST_MEDIA_TYPE, OMS_MODULE_MANIFEST_MEDIA_TYPE, OciImageManifest,
    },
    reference::OciArtifactRef,
};
use crate::{
    archive_limits::{MAX_ARCHIVE_BYTES, extract_limits},
    error::StoreError,
    http_download::{self, ARCHIVE_DOWNLOAD_TIMEOUT, with_causes},
    trust::SignedTargetEntry,
    tuf::{
        DEFAULT_TUF_MAX_METADATA_BYTES, DEFAULT_TUF_REQUEST_TIMEOUT_MS,
        validate_archive_with_kernel,
    },
};

/// Verified OCI pull output returned by [`OciStoreClient::fetch_and_verify`].
#[derive(Debug)]
pub(crate) struct VerifiedOciModuleArtifact {
    pub(crate) target: SignedTargetEntry,
    pub(crate) archive_bytes: Vec<u8>,
}

/// Fail-closed OCI Distribution Spec v2 HTTP(S) client with redirect denial, bounded
/// manifest & blob downloads, pre-parse SHA-256 verification, and `oms-store-kernel` archive checks.
#[derive(Debug, Clone)]
pub struct OciStoreClient {
    /// Deadline for a manifest, and how long the server may send nothing during a layer download.
    request_timeout: Duration,
}

impl Default for OciStoreClient {
    fn default() -> Self {
        Self::new()
    }
}

impl OciStoreClient {
    /// Construct a new [`OciStoreClient`] with bounded defaults (`16 MiB` manifest cap,
    /// `256 MiB` layer cap, `15s` request timeout, zero HTTP redirects).
    pub fn new() -> Self {
        Self {
            request_timeout: Duration::from_millis(DEFAULT_TUF_REQUEST_TIMEOUT_MS),
        }
    }

    /// Execute the full OCI Distribution Spec v2 pull and cryptographic verification pipeline
    /// without extracting files to disk:
    /// 1. Parse digest-pinned `oci://...@sha256:<manifest_digest>` (reject mutable tags).
    /// 2. Authenticate `auth_anchor` (Ed25519 attestation or verified TUF `Targets` catalog).
    /// 3. Fetch `/v2/<repo>/manifests/sha256:<manifest_digest>` with bounded size & timeout.
    /// 4. Verify raw manifest SHA-256 equals `<manifest_digest>` **BEFORE parsing JSON**.
    /// 5. Validate manifest media types and locate unique OMS `.tar.gz` layer descriptor.
    /// 6. Verify layer descriptor SHA-256 matches authenticated `target.artifact_digest`.
    /// 7. Fetch `/v2/<repo>/blobs/sha256:<layer_digest>` with bounded cap and verify SHA-256.
    /// 8. Pre-validate archive structure and decompression budget through `oms-store-kernel`.
    pub(crate) async fn fetch_and_verify(
        &self,
        raw_oci_uri: &str,
        auth_anchor: &OciAuthAnchor,
        expected_target_triple: &TargetTriple,
    ) -> Result<VerifiedOciModuleArtifact, StoreError> {
        // Step 1: Parse immutable digest-pinned OCI reference (mutable tags fail closed here).
        let oci_ref = OciArtifactRef::parse(raw_oci_uri)?;

        // Step 2: Verify cryptographic authentication anchor & target triple match.
        let target = auth_anchor.verify_for_ref(&oci_ref)?;
        if !target.runs_on(expected_target_triple) {
            return Err(StoreError::TargetNotFound {
                module_id: target.module_id.as_str().to_owned(),
                version: Some(target.version.to_string()),
                target_triple: expected_target_triple.as_str().to_owned(),
            });
        }

        let http_client = http_download::client(self.request_timeout).map_err(|reason| {
            StoreError::OciTransport {
                url: oci_ref.to_uri(),
                reason,
            }
        })?;

        // Step 3: Fetch `/v2/<repo>/manifests/sha256:<manifest_digest>` with bounded size.
        let manifest_url = oci_ref.manifest_url()?;
        let accept_header =
            format!("{OCI_IMAGE_MANIFEST_MEDIA_TYPE}, {OMS_MODULE_MANIFEST_MEDIA_TYPE}");
        let manifest_request = http_client
            .get(manifest_url.clone())
            .header(reqwest::header::ACCEPT, accept_header)
            .timeout(self.request_timeout);
        let manifest_resp = send(manifest_request, &manifest_url, "manifest").await?;

        let resp_content_type = manifest_resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(|ct| {
                ct.split(';')
                    .next()
                    .unwrap_or(ct)
                    .trim()
                    .to_ascii_lowercase()
            });

        let raw_manifest_bytes =
            read_body(manifest_resp, &manifest_url, DEFAULT_TUF_MAX_METADATA_BYTES).await?;

        // Step 4: Verify exact SHA-256 of raw manifest bytes BEFORE parsing JSON!
        let actual_manifest_digest = ContentDigest::sha256_of(&raw_manifest_bytes);
        if actual_manifest_digest != oci_ref.manifest_digest {
            return Err(StoreError::DigestMismatch {
                subject: format!("OCI manifest '{}'", manifest_url.path()),
                expected: oci_ref.manifest_digest.as_hex().to_owned(),
                actual: actual_manifest_digest.as_hex().to_owned(),
            });
        }

        if let Some(ct) = resp_content_type.as_deref() {
            if ct != OCI_IMAGE_MANIFEST_MEDIA_TYPE
                && ct != OMS_MODULE_MANIFEST_MEDIA_TYPE
                && ct != "application/json"
            {
                return Err(StoreError::OciManifestInvalid(format!(
                    "unexpected HTTP Content-Type '{ct}' on OCI manifest response"
                )));
            }
        }

        // Step 5: Parse OCI manifest JSON and locate unique OMS module `.tar.gz` layer.
        let oci_manifest: OciImageManifest =
            serde_json::from_slice(&raw_manifest_bytes).map_err(|error| {
                StoreError::OciManifestInvalid(format!(
                    "failed to parse OCI manifest JSON: {error}"
                ))
            })?;
        let module_layer = oci_manifest.validate_and_locate_module_layer()?;

        // Step 6: Verify layer descriptor digest matches authenticated target's `artifact_digest`!
        let layer_descriptor_digest = module_layer.parse_artifact_digest()?;
        if layer_descriptor_digest != target.artifact_digest {
            return Err(StoreError::DigestMismatch {
                subject: format!(
                    "OCI module layer descriptor digest for '{}'",
                    target.module_id
                ),
                expected: target.artifact_digest.as_hex().to_owned(),
                actual: layer_descriptor_digest.as_hex().to_owned(),
            });
        }

        if module_layer.size > MAX_ARCHIVE_BYTES as u64 {
            return Err(StoreError::OciTransport {
                url: manifest_url.to_string(),
                reason: format!(
                    "OCI module layer descriptor size {} exceeds max allowed {MAX_ARCHIVE_BYTES} bytes",
                    module_layer.size
                ),
            });
        }

        // Step 7: Fetch `/v2/<repo>/blobs/sha256:<layer_digest>` with bounded cap & verify SHA-256!
        let blob_url = oci_ref.blob_url(layer_descriptor_digest.as_hex())?;
        let blob_request = http_client
            .get(blob_url.clone())
            .timeout(ARCHIVE_DOWNLOAD_TIMEOUT);
        let blob_resp = send(blob_request, &blob_url, "layer blob").await?;
        let archive_bytes = read_body(blob_resp, &blob_url, MAX_ARCHIVE_BYTES).await?;

        let actual_layer_digest = ArtifactDigest::sha256_of(&archive_bytes);
        if actual_layer_digest != layer_descriptor_digest {
            return Err(StoreError::DigestMismatch {
                subject: format!("OCI module layer blob '{}'", blob_url.path()),
                expected: layer_descriptor_digest.as_hex().to_owned(),
                actual: actual_layer_digest.as_hex().to_owned(),
            });
        }

        if archive_bytes.len() as u64 != module_layer.size {
            return Err(StoreError::OciManifestInvalid(format!(
                "OCI layer blob byte length {} disagrees with descriptor size {}",
                archive_bytes.len(),
                module_layer.size
            )));
        }

        // Step 8: Pre-extraction Verus-verified `oms-store-kernel` archive safety validation!
        validate_archive_with_kernel(&archive_bytes, &extract_limits())?;

        Ok(VerifiedOciModuleArtifact {
            target,
            archive_bytes,
        })
    }
}

/// Send `request` and accept only a success status. `subject` names the file in errors.
async fn send(
    request: reqwest::RequestBuilder,
    url: &Url,
    subject: &str,
) -> Result<reqwest::Response, StoreError> {
    let response = request
        .send()
        .await
        .map_err(|error| StoreError::OciTransport {
            url: url.to_string(),
            reason: format!("HTTP GET {subject} failed: {}", with_causes(&error)),
        })?;
    if !response.status().is_success() {
        return Err(StoreError::OciTransport {
            url: url.to_string(),
            reason: format!("unexpected HTTP status {}", response.status()),
        });
    }
    Ok(response)
}

async fn read_body(
    response: reqwest::Response,
    url: &Url,
    max_bytes: usize,
) -> Result<Vec<u8>, StoreError> {
    http_download::read_bounded(response, max_bytes)
        .await
        .map_err(|reason| StoreError::OciTransport {
            url: url.to_string(),
            reason,
        })
}
