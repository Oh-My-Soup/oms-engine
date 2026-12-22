//! Downloads an OCI module and verifies it against its authentication anchor.

use std::time::Duration;

use oms_contracts::{ArtifactDigest, ContentDigest, TargetTriple};
use oms_platform_fs_safe::ExtractLimits;
use oms_store_kernel::ArchiveBudget;
use url::Url;

use super::{
    attestation::OciAuthAnchor,
    image_manifest::{
        OCI_IMAGE_MANIFEST_MEDIA_TYPE, OMS_MODULE_MANIFEST_MEDIA_TYPE, OciImageManifest,
    },
    reference::{OciArtifactRef, OciHttpScheme},
};
use crate::{
    error::StoreError,
    trust::SignedTargetEntry,
    tuf::{
        DEFAULT_TUF_MAX_ARCHIVE_BYTES, DEFAULT_TUF_MAX_METADATA_BYTES,
        DEFAULT_TUF_REQUEST_TIMEOUT_MS, validate_archive_with_kernel,
    },
};

/// Verified OCI pull output returned by [`OciStoreClient::fetch_and_verify`].
#[derive(Debug, Clone)]
pub struct VerifiedOciModuleArtifact {
    pub oci_ref: OciArtifactRef,
    pub oci_manifest: OciImageManifest,
    pub target: SignedTargetEntry,
    pub archive_bytes: Vec<u8>,
    pub archive_budget: ArchiveBudget,
}

/// Fail-closed OCI Distribution Spec v2 HTTP(S) client with redirect denial, bounded
/// manifest & blob downloads, pre-parse SHA-256 verification, and `oms-store-kernel` archive checks.
#[derive(Debug, Clone)]
pub struct OciStoreClient {
    scheme: OciHttpScheme,
    max_manifest_bytes: usize,
    max_blob_bytes: usize,
    request_timeout_ms: u64,
    extract_limits: ExtractLimits,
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
            scheme: OciHttpScheme::HttpsWithLoopbackHttp,
            max_manifest_bytes: DEFAULT_TUF_MAX_METADATA_BYTES,
            max_blob_bytes: DEFAULT_TUF_MAX_ARCHIVE_BYTES,
            request_timeout_ms: DEFAULT_TUF_REQUEST_TIMEOUT_MS,
            extract_limits: ExtractLimits {
                max_entries: 4096,
                max_file_bytes: 128 * 1024 * 1024,
                max_total_bytes: 256 * 1024 * 1024,
                max_path_depth: 32,
                max_path_bytes: 1024,
                allow_executable_files: true,
                extra_reserved_names: Vec::new(),
            },
        }
    }

    /// Configure the HTTP(S) scheme policy (`HttpsWithLoopbackHttp` by default).
    pub fn with_scheme(mut self, scheme: OciHttpScheme) -> Self {
        self.scheme = scheme;
        self
    }

    /// Override maximum accepted OCI manifest JSON byte size.
    pub fn with_max_manifest_bytes(mut self, max_manifest_bytes: usize) -> Self {
        self.max_manifest_bytes = max_manifest_bytes;
        self
    }

    /// Override maximum accepted OCI `.tar.gz` layer blob byte size.
    pub fn with_max_blob_bytes(mut self, max_blob_bytes: usize) -> Self {
        self.max_blob_bytes = max_blob_bytes;
        self
    }

    /// Override HTTP request timeout in milliseconds.
    pub fn with_request_timeout_ms(mut self, request_timeout_ms: u64) -> Self {
        self.request_timeout_ms = request_timeout_ms;
        self
    }

    /// Override archive extraction budget limits checked by `oms-store-kernel`.
    pub fn with_extract_limits(mut self, extract_limits: ExtractLimits) -> Self {
        self.extract_limits = extract_limits;
        self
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
    pub async fn fetch_and_verify(
        &self,
        raw_oci_uri: &str,
        auth_anchor: &OciAuthAnchor,
        expected_target_triple: &TargetTriple,
    ) -> Result<VerifiedOciModuleArtifact, StoreError> {
        // Step 1: Parse immutable digest-pinned OCI reference (mutable tags fail closed here).
        let oci_ref = OciArtifactRef::parse(raw_oci_uri)?;

        // Step 2: Verify cryptographic authentication anchor & target triple match.
        let target = auth_anchor.verify_for_ref(&oci_ref)?;
        if &target.target_triple != expected_target_triple {
            return Err(StoreError::TargetNotFound {
                module_id: target.module_id.as_str().to_owned(),
                version: Some(target.version.to_string()),
                target_triple: expected_target_triple.as_str().to_owned(),
            });
        }

        let http_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_millis(self.request_timeout_ms))
            .build()
            .map_err(|error| StoreError::OciTransport {
                url: oci_ref.to_uri(),
                reason: format!("failed to build OCI HTTP client: {error}"),
            })?;

        // Step 3: Fetch `/v2/<repo>/manifests/sha256:<manifest_digest>` with bounded size.
        let manifest_url = oci_ref.manifest_url(self.scheme)?;
        let accept_header =
            format!("{OCI_IMAGE_MANIFEST_MEDIA_TYPE}, {OMS_MODULE_MANIFEST_MEDIA_TYPE}");
        let manifest_resp = http_client
            .get(manifest_url.clone())
            .header(reqwest::header::ACCEPT, accept_header)
            .send()
            .await
            .map_err(|error| StoreError::OciTransport {
                url: manifest_url.to_string(),
                reason: format!("HTTP GET manifest failed: {error}"),
            })?;

        if !manifest_resp.status().is_success() {
            return Err(StoreError::OciTransport {
                url: manifest_url.to_string(),
                reason: format!("unexpected HTTP status {}", manifest_resp.status()),
            });
        }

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
            read_oci_response_bounded(manifest_resp, &manifest_url, self.max_manifest_bytes)
                .await?;

        // Step 4: Verify exact SHA-256 of raw manifest bytes BEFORE parsing JSON!
        let actual_manifest_digest = ContentDigest::sha256_of(&raw_manifest_bytes);
        if actual_manifest_digest != oci_ref.manifest_digest {
            return Err(StoreError::DigestMismatch {
                subject: format!("OCI manifest '{}'", oci_ref.manifest_v2_path()),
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

        if module_layer.size > self.max_blob_bytes as u64 {
            return Err(StoreError::OciTransport {
                url: manifest_url.to_string(),
                reason: format!(
                    "OCI module layer descriptor size {} exceeds max allowed {} bytes",
                    module_layer.size, self.max_blob_bytes
                ),
            });
        }

        // Step 7: Fetch `/v2/<repo>/blobs/sha256:<layer_digest>` with bounded cap & verify SHA-256!
        let blob_url = oci_ref.blob_url(self.scheme, layer_descriptor_digest.as_hex())?;
        let blob_resp = http_client
            .get(blob_url.clone())
            .send()
            .await
            .map_err(|error| StoreError::OciTransport {
                url: blob_url.to_string(),
                reason: format!("HTTP GET layer blob failed: {error}"),
            })?;

        if !blob_resp.status().is_success() {
            return Err(StoreError::OciTransport {
                url: blob_url.to_string(),
                reason: format!("unexpected HTTP status {}", blob_resp.status()),
            });
        }

        let archive_bytes =
            read_oci_response_bounded(blob_resp, &blob_url, self.max_blob_bytes).await?;

        let actual_layer_digest = ArtifactDigest::sha256_of(&archive_bytes);
        if actual_layer_digest != layer_descriptor_digest {
            return Err(StoreError::DigestMismatch {
                subject: format!(
                    "OCI module layer blob '{}'",
                    oci_ref.blob_v2_path(layer_descriptor_digest.as_hex())
                ),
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
        let archive_budget = validate_archive_with_kernel(&archive_bytes, &self.extract_limits)?;

        Ok(VerifiedOciModuleArtifact {
            oci_ref,
            oci_manifest,
            target,
            archive_bytes,
            archive_budget,
        })
    }
}

async fn read_oci_response_bounded(
    mut resp: reqwest::Response,
    url: &Url,
    max_bytes: usize,
) -> Result<Vec<u8>, StoreError> {
    if let Some(content_len) = resp.content_length() {
        if content_len > max_bytes as u64 {
            return Err(StoreError::OciTransport {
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
        .map_err(|error| StoreError::OciTransport {
            url: url.to_string(),
            reason: format!("error reading OCI HTTP stream: {error}"),
        })?
    {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(StoreError::OciTransport {
                url: url.to_string(),
                reason: format!("OCI response body exceeds maximum allowed {max_bytes} bytes"),
            });
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}
