//! Phase 3 Pinned & Attested OCI Distribution v1.1 Module Adapter
//! (RFC-0001 v5 §5.1–§5.3, §7 Phase 3, R20–R22, B5).
//!
//! # Security Guarantees
//! - **Strict Digest Pinning (`R20`, `R21`)**: Mutable tag references (`oci://.../repo:latest`,
//!   `oci://.../repo:0.1.0`, or bare repository URIs without `@sha256:<64-hex>`) fail closed
//!   with [`StoreError::OciMutableTagRejected`] unless explicitly resolved to an immutable
//!   `@sha256:<manifest_digest>` through a verified TUF `Targets` catalog.
//! - **Pre-Parse Manifest Hash Verification**: Raw bytes fetched from
//!   `/v2/<repo>/manifests/sha256:<manifest_digest>` are hashed with SHA-256 and compared against
//!   `<manifest_digest>` *before* JSON deserialization.
//! - **Authenticated Target & Layer Digest Binding**: The OCI module layer
//!   (`application/vnd.oms.module.layer.v1.tar+gzip`) digest must match an independently
//!   authenticated [`OciAuthAnchor`] (`VerifiedTufTarget` or `SignedTargetAttestation`), and the
//!   downloaded `/v2/<repo>/blobs/sha256:<layer_digest>` bytes are SHA-256 verified and checked
//!   through `oms-store-kernel` (`ArchiveBudget` + `validate_relative_components`) prior to
//!   confined `openat2` extraction.

use std::{collections::BTreeMap, time::Duration};

use oms_contracts::{
    ArtifactDigest, ContentDigest, ModuleTransport, RelativeResourcePath, StoreTrustRootId,
    TargetTriple, TrustClass,
};
use oms_platform_fs_safe::ExtractLimits;
use oms_store_kernel::{ArchiveBudget, StoreKernelError};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    error::StoreError,
    fs_util::now_unix_secs,
    trust::{
        PackagedModuleArtifact, SignedTargetEntry, StoreKeypair, TrustedStoreRoot,
        decode_verifying_key, verify_ed25519_signature,
    },
    tuf::{
        DEFAULT_TUF_MAX_ARCHIVE_BYTES, DEFAULT_TUF_MAX_METADATA_BYTES,
        DEFAULT_TUF_REQUEST_TIMEOUT_MS, TufRoleKind, VerifiedTufCatalog, canonical_tuf_json_bytes,
        validate_archive_with_kernel, validate_relative_path_with_kernel,
    },
};

/// Canonical OCI Image Manifest v1 schema version (`2`).
pub const OCI_MANIFEST_SCHEMA_VERSION: u32 = 2;

/// Standard OCI Image Manifest v1 media type.
pub const OCI_IMAGE_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";

/// OMS v2 dedicated OCI module manifest media type / artifactType.
pub const OMS_MODULE_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oms.module.manifest.v1+json";

/// OMS v2 dedicated OCI module config blob media type.
pub const OMS_MODULE_CONFIG_MEDIA_TYPE: &str = "application/vnd.oms.module.config.v1+json";

/// Standard OCI v1.1 empty config descriptor media type.
pub const OCI_EMPTY_CONFIG_MEDIA_TYPE: &str = "application/vnd.oci.empty.v1+json";

/// Standard OCI Image Config v1 media type.
pub const OCI_IMAGE_CONFIG_MEDIA_TYPE: &str = "application/vnd.oci.image.config.v1+json";

/// OMS v2 `.tar.gz` module layer media type inside an OCI manifest.
pub const OMS_MODULE_LAYER_MEDIA_TYPE: &str = "application/vnd.oms.module.layer.v1.tar+gzip";

/// Schema version for [`OciAttestationEnvelope`].
pub const OCI_ATTESTATION_SCHEMA_VERSION: u32 = 1;

/// Standard OMS OCI manifest annotation keys.
pub const ANNOTATION_OMS_MODULE_ID: &str = "org.ohmysoup.oms.module.id";
pub const ANNOTATION_OMS_MODULE_VERSION: &str = "org.ohmysoup.oms.module.version";
pub const ANNOTATION_OMS_TARGET_TRIPLE: &str = "org.ohmysoup.oms.module.target_triple";
pub const ANNOTATION_OMS_MANIFEST_SHA256: &str = "org.ohmysoup.oms.module.manifest_sha256";

/// Transport scheme policy used by [`OciStoreClient`] when translating `oci://<host[:port]>/...`
/// into OCI Distribution v2 HTTP(S) requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OciHttpScheme {
    /// Enforce `https://` for all remote registries while permitting `http://` on loopback
    /// addresses (`127.0.0.0/8`, `localhost`, `[::1]`) for local registries and integration tests.
    #[default]
    HttpsWithLoopbackHttp,
    /// Require `https://` unconditionally (even for loopback).
    HttpsOnly,
    /// Force `http://` (explicit local testing override only).
    HttpOnly,
}

impl OciHttpScheme {
    fn resolve_for_registry(self, registry_authority: &str) -> &'static str {
        match self {
            Self::HttpsOnly => "https",
            Self::HttpOnly => "http",
            Self::HttpsWithLoopbackHttp => {
                if is_loopback_authority(registry_authority) {
                    "http"
                } else {
                    "https"
                }
            }
        }
    }
}

/// Immutable, digest-pinned OCI module reference:
/// `oci://<host[:port]>/<namespace>/<repo>@sha256:<64-lowercase-hex>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciArtifactRef {
    /// Registry authority (`<host>` or `<host>:<port>`, e.g. `"ghcr.io"` or `"127.0.0.1:5000"`).
    pub registry: String,
    /// Validated multi-segment OCI repository path (e.g. `"oms/tool-files"`).
    pub repository: String,
    /// Immutable SHA-256 digest of the raw OCI manifest JSON document.
    pub manifest_digest: ContentDigest,
}

impl OciArtifactRef {
    /// Parse a strictly digest-pinned `oci://<host[:port]>/<namespace>/<repo>@sha256:<64-hex>` URI.
    ///
    /// Fails closed with [`StoreError::OciMutableTagRejected`] if the URI omits `@sha256:...`
    /// or attempts to use a mutable tag (`:latest`, `:0.1.0`, etc.).
    pub fn parse(raw_uri: &str) -> Result<Self, StoreError> {
        let trimmed = raw_uri.trim();
        if trimmed.is_empty() {
            return Err(StoreError::OciInvalidReference {
                reference: raw_uri.to_owned(),
                reason: "OCI reference must not be empty".to_owned(),
            });
        }
        if trimmed.bytes().any(|byte| byte == 0) || trimmed.contains('\\') {
            return Err(StoreError::OciInvalidReference {
                reference: trimmed.to_owned(),
                reason: "OCI reference must not contain NUL bytes or backslashes".to_owned(),
            });
        }
        if trimmed.contains('?') || trimmed.contains('#') {
            return Err(StoreError::OciInvalidReference {
                reference: trimmed.to_owned(),
                reason: "OCI reference must not contain query or fragment components".to_owned(),
            });
        }

        let Some(rest) = strip_oci_scheme(trimmed) else {
            return Err(StoreError::OciInvalidReference {
                reference: trimmed.to_owned(),
                reason: "OCI reference must begin with 'oci://'".to_owned(),
            });
        };

        let Some((authority, path_and_ref)) = rest.split_once('/') else {
            return Err(StoreError::OciInvalidReference {
                reference: trimmed.to_owned(),
                reason: "OCI reference must include '/<namespace>/<repo>@sha256:<64-hex>'"
                    .to_owned(),
            });
        };

        validate_registry_authority(authority, trimmed)?;

        if path_and_ref.is_empty() {
            return Err(StoreError::OciInvalidReference {
                reference: trimmed.to_owned(),
                reason: "OCI repository path must not be empty".to_owned(),
            });
        }

        let Some((repo_part, digest_part)) = path_and_ref.split_once('@') else {
            // No `@digest` component at all -> mutable tag or unpinned floating repo reference!
            let reason = if let Some((_, tag)) = path_and_ref.rsplit_once(':') {
                format!(
                    "mutable tag ':{tag}' is forbidden without TUF resolution to an immutable '@sha256:<64-hex>' digest"
                )
            } else {
                "unpinned OCI repository reference without '@sha256:<64-hex>' is forbidden"
                    .to_owned()
            };
            return Err(StoreError::OciMutableTagRejected {
                reference: trimmed.to_owned(),
                reason,
            });
        };

        if digest_part.contains('@') {
            return Err(StoreError::OciInvalidReference {
                reference: trimmed.to_owned(),
                reason: "multiple '@' digest separators in OCI reference".to_owned(),
            });
        }

        if repo_part.contains(':') {
            return Err(StoreError::OciMutableTagRejected {
                reference: trimmed.to_owned(),
                reason: "OCI repository component must not include a mutable ':tag' qualifier"
                    .to_owned(),
            });
        }

        validate_oci_repository_path(repo_part, trimmed)?;

        let Some(hex_digest) = digest_part.strip_prefix("sha256:") else {
            return Err(StoreError::OciInvalidReference {
                reference: trimmed.to_owned(),
                reason: format!(
                    "OCI digest must use 'sha256:<64-lowercase-hex>', found '{digest_part}'"
                ),
            });
        };

        let manifest_digest = ContentDigest::from_hex(hex_digest).map_err(|error| {
            StoreError::OciInvalidReference {
                reference: trimmed.to_owned(),
                reason: format!("invalid manifest SHA-256 hex digest: {error}"),
            }
        })?;

        Ok(Self {
            registry: authority.to_owned(),
            repository: repo_part.to_owned(),
            manifest_digest,
        })
    }

    /// Resolve a mutable OCI tag reference (`oci://<host[:port]>/<namespace>/<repo>:<tag>`)
    /// into an immutable [`OciArtifactRef`] + [`OciAuthAnchor::VerifiedTufTarget`] strictly via
    /// an authenticated [`VerifiedTufCatalog`] (`R20`, `R21`).
    ///
    /// - If `<tag>` is `"latest"`, resolves the highest verified `SemVer` version in `catalog.targets`.
    /// - Otherwise `<tag>` (optionally prefixed with `'v'`) must parse as an exact `SemVer` version
    ///   present in `catalog.targets`.
    /// - `manifest_digests_by_artifact` maps the TUF-authenticated `target.artifact_digest` to its
    ///   immutable OCI manifest SHA-256 digest.
    pub fn resolve_mutable_tag_via_tuf(
        raw_tagged_uri: &str,
        catalog: &VerifiedTufCatalog,
        module_id: &str,
        target_triple: &TargetTriple,
        manifest_digests_by_artifact: &BTreeMap<ArtifactDigest, ContentDigest>,
    ) -> Result<(Self, OciAuthAnchor), StoreError> {
        Self::resolve_mutable_tag_via_tuf_at(
            raw_tagged_uri,
            catalog,
            module_id,
            target_triple,
            manifest_digests_by_artifact,
            now_unix_secs(),
        )
    }

    /// Resolve a mutable OCI tag reference via a [`VerifiedTufCatalog`] evaluated at an
    /// explicit `now_unix_secs` timestamp (enforcing full TUF role expiry and
    /// `timestamp -> snapshot -> targets` SHA-256 linkage).
    pub fn resolve_mutable_tag_via_tuf_at(
        raw_tagged_uri: &str,
        catalog: &VerifiedTufCatalog,
        module_id: &str,
        target_triple: &TargetTriple,
        manifest_digests_by_artifact: &BTreeMap<ArtifactDigest, ContentDigest>,
        now_unix_secs: u64,
    ) -> Result<(Self, OciAuthAnchor), StoreError> {
        // Re-verify the TUF catalog's cryptographic quorum, role freshness, and digest chain
        // before trusting any target resolution.
        verify_tuf_catalog_quorum_at(catalog, now_unix_secs)?;

        let trimmed = raw_tagged_uri.trim();
        if trimmed.contains('@') {
            let parsed = Self::parse(trimmed)?;
            let requested_target = catalog
                .targets
                .signed
                .resolve_target(module_id, None, target_triple)?
                .clone();
            let anchor = OciAuthAnchor::VerifiedTufTarget {
                catalog: catalog.clone(),
                target: requested_target,
            };
            return Ok((parsed, anchor));
        }

        let Some(rest) = strip_oci_scheme(trimmed) else {
            return Err(StoreError::OciInvalidReference {
                reference: trimmed.to_owned(),
                reason: "OCI reference must begin with 'oci://'".to_owned(),
            });
        };
        let Some((authority, path_and_tag)) = rest.split_once('/') else {
            return Err(StoreError::OciInvalidReference {
                reference: trimmed.to_owned(),
                reason: "OCI reference must include '/<namespace>/<repo>:<tag>'".to_owned(),
            });
        };
        validate_registry_authority(authority, trimmed)?;

        let (repo_part, tag_opt) = match path_and_tag.rsplit_once(':') {
            Some((repo, tag)) => {
                if tag.is_empty() || tag.contains('/') {
                    return Err(StoreError::OciInvalidReference {
                        reference: trimmed.to_owned(),
                        reason: "malformed OCI tag separator".to_owned(),
                    });
                }
                (repo, Some(tag))
            }
            None => (path_and_tag, None),
        };
        validate_oci_repository_path(repo_part, trimmed)?;

        let version_filter: Option<String> = match tag_opt {
            None | Some("latest") => None,
            Some(ver_tag) => {
                let clean = ver_tag.strip_prefix('v').unwrap_or(ver_tag);
                let parsed_ver = semver::Version::parse(clean).map_err(|error| {
                    StoreError::OciInvalidReference {
                        reference: trimmed.to_owned(),
                        reason: format!(
                            "OCI tag '{ver_tag}' is not a valid semantic version: {error}"
                        ),
                    }
                })?;
                Some(parsed_ver.to_string())
            }
        };

        let target = catalog
            .targets
            .signed
            .resolve_target(module_id, version_filter.as_deref(), target_triple)?
            .clone();

        let manifest_digest = manifest_digests_by_artifact
            .get(&target.artifact_digest)
            .ok_or_else(|| {
                StoreError::OciManifestInvalid(format!(
                    "no pinned OCI manifest digest registered for TUF-verified artifact {}",
                    target.artifact_digest
                ))
            })?
            .clone();

        let pinned_ref = Self {
            registry: authority.to_owned(),
            repository: repo_part.to_owned(),
            manifest_digest,
        };
        let anchor = OciAuthAnchor::VerifiedTufTarget {
            catalog: catalog.clone(),
            target,
        };
        Ok((pinned_ref, anchor))
    }

    /// Format as canonical `oci://<registry>/<repository>@sha256:<manifest_digest>`.
    pub fn to_uri(&self) -> String {
        format!(
            "oci://{}/{}@sha256:{}",
            self.registry,
            self.repository,
            self.manifest_digest.as_hex()
        )
    }

    /// OCI Distribution Spec v2 manifest endpoint path:
    /// `/v2/<repository>/manifests/sha256:<manifest_digest>`.
    pub fn manifest_v2_path(&self) -> String {
        format!(
            "/v2/{}/manifests/sha256:{}",
            self.repository,
            self.manifest_digest.as_hex()
        )
    }

    /// OCI Distribution Spec v2 blob endpoint path:
    /// `/v2/<repository>/blobs/sha256:<blob_digest_hex>`.
    pub fn blob_v2_path(&self, blob_digest_hex: &str) -> String {
        format!("/v2/{}/blobs/sha256:{blob_digest_hex}", self.repository)
    }

    fn manifest_url(&self, scheme: OciHttpScheme) -> Result<Url, StoreError> {
        let http_scheme = scheme.resolve_for_registry(&self.registry);
        let raw = format!(
            "{http_scheme}://{}{}",
            self.registry,
            self.manifest_v2_path()
        );
        Url::parse(&raw).map_err(|error| StoreError::OciTransport {
            url: raw,
            reason: format!("invalid OCI manifest URL: {error}"),
        })
    }

    fn blob_url(&self, scheme: OciHttpScheme, blob_digest_hex: &str) -> Result<Url, StoreError> {
        let http_scheme = scheme.resolve_for_registry(&self.registry);
        let raw = format!(
            "{http_scheme}://{}{}",
            self.registry,
            self.blob_v2_path(blob_digest_hex)
        );
        Url::parse(&raw).map_err(|error| StoreError::OciTransport {
            url: raw,
            reason: format!("invalid OCI blob URL: {error}"),
        })
    }
}

impl std::fmt::Display for OciArtifactRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_uri())
    }
}

/// Content-addressed descriptor inside an [`OciImageManifest`] (OCI Image Spec v1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciDescriptor {
    #[serde(rename = "mediaType")]
    pub media_type: String,
    pub digest: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

impl OciDescriptor {
    /// Parse `self.digest` (`"sha256:<64-lowercase-hex>"`) into a [`ContentDigest`].
    pub fn parse_content_digest(&self) -> Result<ContentDigest, StoreError> {
        let hex_part = self.digest.strip_prefix("sha256:").ok_or_else(|| {
            StoreError::OciManifestInvalid(format!(
                "OCI descriptor digest '{}' must use 'sha256:<64-lowercase-hex>'",
                self.digest
            ))
        })?;
        ContentDigest::from_hex(hex_part).map_err(|error| {
            StoreError::OciManifestInvalid(format!(
                "invalid OCI descriptor SHA-256 digest '{}': {error}",
                self.digest
            ))
        })
    }

    /// Parse `self.digest` (`"sha256:<64-lowercase-hex>"`) into an [`ArtifactDigest`].
    pub fn parse_artifact_digest(&self) -> Result<ArtifactDigest, StoreError> {
        let hex_part = self.digest.strip_prefix("sha256:").ok_or_else(|| {
            StoreError::OciManifestInvalid(format!(
                "OCI layer descriptor digest '{}' must use 'sha256:<64-lowercase-hex>'",
                self.digest
            ))
        })?;
        ArtifactDigest::from_hex(hex_part).map_err(|error| {
            StoreError::OciManifestInvalid(format!(
                "invalid OCI layer descriptor SHA-256 digest '{}': {error}",
                self.digest
            ))
        })
    }
}

/// OCI Distribution v1.1 / OCI Image Manifest v1 document (`schemaVersion: 2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciImageManifest {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "mediaType", default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    #[serde(
        rename = "artifactType",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub artifact_type: Option<String>,
    pub config: OciDescriptor,
    pub layers: Vec<OciDescriptor>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

impl OciImageManifest {
    /// Validate OCI manifest schema version, manifest & config media types, and locate the
    /// unique OMS `.tar.gz` module layer (`application/vnd.oms.module.layer.v1.tar+gzip`).
    pub fn validate_and_locate_module_layer(&self) -> Result<&OciDescriptor, StoreError> {
        if self.schema_version != OCI_MANIFEST_SCHEMA_VERSION {
            return Err(StoreError::OciManifestInvalid(format!(
                "unsupported OCI manifest schemaVersion {}, expected {}",
                self.schema_version, OCI_MANIFEST_SCHEMA_VERSION
            )));
        }

        match self.media_type.as_deref() {
            Some(OCI_IMAGE_MANIFEST_MEDIA_TYPE | OMS_MODULE_MANIFEST_MEDIA_TYPE) => {}
            Some(other) => {
                return Err(StoreError::OciManifestInvalid(format!(
                    "unsupported OCI manifest mediaType '{other}' (expected '{OCI_IMAGE_MANIFEST_MEDIA_TYPE}' or '{OMS_MODULE_MANIFEST_MEDIA_TYPE}')"
                )));
            }
            None => {
                return Err(StoreError::OciManifestInvalid(
                    "OCI manifest must explicitly declare mediaType".to_owned(),
                ));
            }
        }

        match self.config.media_type.as_str() {
            OMS_MODULE_CONFIG_MEDIA_TYPE
            | OCI_EMPTY_CONFIG_MEDIA_TYPE
            | OCI_IMAGE_CONFIG_MEDIA_TYPE => {}
            other => {
                return Err(StoreError::OciManifestInvalid(format!(
                    "unsupported OCI config descriptor mediaType '{other}'"
                )));
            }
        }
        let _ = self.config.parse_content_digest()?;

        let mut matching_layers = self
            .layers
            .iter()
            .filter(|layer| layer.media_type == OMS_MODULE_LAYER_MEDIA_TYPE);

        let Some(module_layer) = matching_layers.next() else {
            return Err(StoreError::OciManifestInvalid(format!(
                "OCI manifest contains no OMS module layer with mediaType '{OMS_MODULE_LAYER_MEDIA_TYPE}'"
            )));
        };

        if matching_layers.next().is_some() {
            return Err(StoreError::OciManifestInvalid(format!(
                "OCI manifest contains multiple '{OMS_MODULE_LAYER_MEDIA_TYPE}' layers; expected exactly one"
            )));
        }

        if module_layer.size == 0 {
            return Err(StoreError::OciManifestInvalid(
                "OCI module layer descriptor size must be > 0".to_owned(),
            ));
        }
        let _ = module_layer.parse_artifact_digest()?;

        Ok(module_layer)
    }
}

/// Structured OMS module configuration serialized into the OCI `config` blob by
/// [`build_oci_module_bundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciModuleConfig {
    pub module_id: String,
    pub publisher_id: String,
    pub version: semver::Version,
    pub target_triple: TargetTriple,
    pub transport: ModuleTransport,
    pub trust_class: TrustClass,
    pub entrypoint_rel_path: RelativeResourcePath,
    pub manifest_sha256: ContentDigest,
}

/// Independently bootstrapped Ed25519 trust root used to verify [`OciAttestationEnvelope`]s.
///
/// Configured exclusively from trusted local user/admin configuration — never from an
/// untrusted project repository's `oms.lock` or unverified registry headers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciTrustRoot {
    pub trust_root_id: StoreTrustRootId,
    pub public_key_hex: String,
}

impl OciTrustRoot {
    /// Construct and validate an [`OciTrustRoot`] with a 32-byte Ed25519 verifying key.
    pub fn new(
        trust_root_id: StoreTrustRootId,
        public_key_hex: impl Into<String>,
    ) -> Result<Self, StoreError> {
        let public_key_hex = public_key_hex.into();
        let _ = decode_verifying_key(&public_key_hex)?;
        Ok(Self {
            trust_root_id,
            public_key_hex,
        })
    }

    /// Derive an [`OciTrustRoot`] from an existing [`TrustedStoreRoot`].
    pub fn from_trusted_store_root(root: &TrustedStoreRoot) -> Result<Self, StoreError> {
        Self::new(root.trust_root_id.clone(), root.public_key_hex.clone())
    }
}

#[derive(Debug, Clone, Serialize)]
struct UnsignedOciAttestationPayload<'a> {
    schema_version: u32,
    oci_repository: &'a str,
    oci_manifest_digest: &'a ContentDigest,
    oci_layer_digest: &'a ArtifactDigest,
    target: &'a SignedTargetEntry,
    issued_at_unix_secs: u64,
}

/// Ed25519-signed attestation envelope binding an immutable OCI manifest digest + layer digest
/// to an OMS [`SignedTargetEntry`] (`ModuleIdentity`, `manifest_sha256`, `requested_capabilities`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OciAttestationEnvelope {
    pub schema_version: u32,
    pub oci_repository: String,
    pub oci_manifest_digest: ContentDigest,
    pub oci_layer_digest: ArtifactDigest,
    pub target: SignedTargetEntry,
    pub issued_at_unix_secs: u64,
    pub signature_hex: String,
}

impl OciAttestationEnvelope {
    /// Deterministically sign an [`OciAttestationEnvelope`] with `keypair`.
    pub fn sign(
        oci_repository: impl Into<String>,
        oci_manifest_digest: ContentDigest,
        target: SignedTargetEntry,
        issued_at_unix_secs: u64,
        keypair: &StoreKeypair,
    ) -> Result<Self, StoreError> {
        let oci_repository = oci_repository.into();
        validate_oci_repository_path(&oci_repository, &oci_repository)?;
        validate_relative_path_with_kernel(target.entrypoint_rel_path.as_str(), &[])?;

        let oci_layer_digest = target.artifact_digest.clone();
        let payload = UnsignedOciAttestationPayload {
            schema_version: OCI_ATTESTATION_SCHEMA_VERSION,
            oci_repository: &oci_repository,
            oci_manifest_digest: &oci_manifest_digest,
            oci_layer_digest: &oci_layer_digest,
            target: &target,
            issued_at_unix_secs,
        };
        let canonical_bytes = canonical_tuf_json_bytes(&payload)?;
        let signature_hex = keypair.sign_bytes(&canonical_bytes);

        Ok(Self {
            schema_version: OCI_ATTESTATION_SCHEMA_VERSION,
            oci_repository,
            oci_manifest_digest,
            oci_layer_digest,
            target,
            issued_at_unix_secs,
            signature_hex,
        })
    }

    /// Authenticate this attestation against `trusted_root` and verify exact cryptographic
    /// binding to `oci_ref` (`repository` + `manifest_digest`) and `target.artifact_digest`.
    pub fn verify(
        &self,
        trusted_root: &OciTrustRoot,
        oci_ref: &OciArtifactRef,
    ) -> Result<&SignedTargetEntry, StoreError> {
        if self.schema_version != OCI_ATTESTATION_SCHEMA_VERSION {
            return Err(StoreError::OciManifestInvalid(format!(
                "unsupported OCI attestation schema_version {}, expected {}",
                self.schema_version, OCI_ATTESTATION_SCHEMA_VERSION
            )));
        }
        if self.target.store_trust_root_id != trusted_root.trust_root_id {
            return Err(StoreError::InvalidTrustRoot(format!(
                "OCI attestation target trust_root_id '{}' does not match configured trust root '{}'",
                self.target.store_trust_root_id, trusted_root.trust_root_id
            )));
        }
        if self.oci_layer_digest != self.target.artifact_digest {
            return Err(StoreError::DigestMismatch {
                subject: "OCI attestation layer digest vs target artifact_digest".to_owned(),
                expected: self.target.artifact_digest.as_hex().to_owned(),
                actual: self.oci_layer_digest.as_hex().to_owned(),
            });
        }

        // Verify detached Ed25519 signature over canonical unsigned payload FIRST.
        let payload = UnsignedOciAttestationPayload {
            schema_version: self.schema_version,
            oci_repository: &self.oci_repository,
            oci_manifest_digest: &self.oci_manifest_digest,
            oci_layer_digest: &self.oci_layer_digest,
            target: &self.target,
            issued_at_unix_secs: self.issued_at_unix_secs,
        };
        let canonical_bytes = canonical_tuf_json_bytes(&payload)?;
        verify_ed25519_signature(
            &trusted_root.public_key_hex,
            &canonical_bytes,
            &self.signature_hex,
        )?;

        if self.oci_repository != oci_ref.repository {
            return Err(StoreError::OciManifestInvalid(format!(
                "OCI attestation repository '{}' does not match requested OCI repository '{}'",
                self.oci_repository, oci_ref.repository
            )));
        }
        if self.oci_manifest_digest != oci_ref.manifest_digest {
            return Err(StoreError::DigestMismatch {
                subject: format!("OCI manifest digest against attestation for '{oci_ref}'"),
                expected: self.oci_manifest_digest.as_hex().to_owned(),
                actual: oci_ref.manifest_digest.as_hex().to_owned(),
            });
        }

        validate_relative_path_with_kernel(self.target.entrypoint_rel_path.as_str(), &[])?;
        Ok(&self.target)
    }
}

/// Cryptographic trust anchor authenticating an OCI pull (`R20`, `R21`).
///
/// An OCI registry itself is treated as an untrusted content-addressed blob transport; every
/// pull MUST be anchored either by a Verus-verified TUF `Targets` catalog or by an Ed25519-signed
/// target attestation under an independently bootstrapped [`OciTrustRoot`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "public variant fields; boxing them would break callers that build or match them"
)]
pub enum OciAuthAnchor {
    /// Target metadata & layer SHA-256 authenticated by a verified TUF `Targets` catalog.
    VerifiedTufTarget {
        catalog: VerifiedTufCatalog,
        target: SignedTargetEntry,
    },
    /// Target metadata, manifest SHA-256, and layer SHA-256 authenticated by an Ed25519-signed
    /// [`OciAttestationEnvelope`].
    SignedTargetAttestation {
        trusted_root: OciTrustRoot,
        signed_entry: OciAttestationEnvelope,
    },
}

impl OciAuthAnchor {
    /// Authenticate the anchor for `oci_ref` at current wall-clock time and return the
    /// verified [`SignedTargetEntry`].
    pub fn verify_for_ref(
        &self,
        oci_ref: &OciArtifactRef,
    ) -> Result<SignedTargetEntry, StoreError> {
        self.verify_for_ref_at(oci_ref, now_unix_secs())
    }

    /// Authenticate the anchor for `oci_ref` at an explicit `now_unix_secs` timestamp
    /// and return the verified [`SignedTargetEntry`].
    pub fn verify_for_ref_at(
        &self,
        oci_ref: &OciArtifactRef,
        now_unix_secs: u64,
    ) -> Result<SignedTargetEntry, StoreError> {
        match self {
            Self::VerifiedTufTarget { catalog, target } => {
                verify_tuf_catalog_quorum_at(catalog, now_unix_secs)?;
                let expected_root_id = &catalog.current_root.signed.store_trust_root_id;
                if &target.store_trust_root_id != expected_root_id {
                    return Err(StoreError::InvalidTrustRoot(format!(
                        "TUF target trust_root_id '{}' disagrees with TUF root '{}'",
                        target.store_trust_root_id, expected_root_id
                    )));
                }
                if !catalog.targets.signed.targets.contains(target) {
                    return Err(StoreError::TargetNotFound {
                        module_id: target.module_id.as_str().to_owned(),
                        version: Some(target.version.to_string()),
                        target_triple: target.target_triple.as_str().to_owned(),
                    });
                }
                validate_relative_path_with_kernel(target.entrypoint_rel_path.as_str(), &[])?;
                Ok(target.clone())
            }
            Self::SignedTargetAttestation {
                trusted_root,
                signed_entry,
            } => {
                let _ = decode_verifying_key(&trusted_root.public_key_hex)?;
                Ok(signed_entry.verify(trusted_root, oci_ref)?.clone())
            }
        }
    }
}

/// Complete publishable OCI Distribution v1.1 module bundle produced by
/// [`build_oci_module_bundle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciModuleBundle {
    pub repository: String,
    pub config: OciModuleConfig,
    pub config_bytes: Vec<u8>,
    pub config_digest: ContentDigest,
    pub layer_bytes: Vec<u8>,
    pub layer_digest: ArtifactDigest,
    pub manifest: OciImageManifest,
    pub manifest_bytes: Vec<u8>,
    pub manifest_digest: ContentDigest,
    pub signed_target: SignedTargetEntry,
    pub attestation: OciAttestationEnvelope,
    pub trust_root: OciTrustRoot,
}

impl OciModuleBundle {
    /// Construct a pinned [`OciArtifactRef`] pointing to this bundle on `registry_host_port`
    /// (e.g. `"127.0.0.1:5000"` or `"ghcr.io"`).
    pub fn artifact_ref(&self, registry_host_port: &str) -> Result<OciArtifactRef, StoreError> {
        let uri = format!(
            "oci://{}/{}@sha256:{}",
            registry_host_port.trim(),
            self.repository,
            self.manifest_digest.as_hex()
        );
        OciArtifactRef::parse(&uri)
    }

    /// Format the canonical digest-pinned `oci://...` URI for `registry_host_port`.
    pub fn pinned_uri(&self, registry_host_port: &str) -> Result<String, StoreError> {
        Ok(self.artifact_ref(registry_host_port)?.to_uri())
    }

    /// Construct the [`OciAuthAnchor::SignedTargetAttestation`] for this signed bundle.
    pub fn signed_auth_anchor(&self) -> OciAuthAnchor {
        OciAuthAnchor::SignedTargetAttestation {
            trusted_root: self.trust_root.clone(),
            signed_entry: self.attestation.clone(),
        }
    }
}

/// Package a [`PackagedModuleArtifact`] (`.tar.gz`) into a deterministic OCI Distribution v1.1
/// config blob + module layer + `OciImageManifest` + Ed25519-signed [`OciAttestationEnvelope`].
pub fn build_oci_module_bundle(
    oci_repository: &str,
    trust_root_id: &StoreTrustRootId,
    packaged: &PackagedModuleArtifact,
    signing_keypair: &StoreKeypair,
    issued_at_unix_secs: u64,
) -> Result<OciModuleBundle, StoreError> {
    validate_oci_repository_path(oci_repository, oci_repository)?;

    let config = OciModuleConfig {
        module_id: packaged.manifest.module_id.as_str().to_owned(),
        publisher_id: packaged.manifest.publisher_id.as_str().to_owned(),
        version: packaged.manifest.module_package_version.clone(),
        target_triple: packaged.manifest.target_triple.clone(),
        transport: packaged.manifest.transport,
        trust_class: packaged.manifest.trust_class,
        entrypoint_rel_path: packaged.entrypoint_rel_path.clone(),
        manifest_sha256: packaged.manifest_sha256.clone(),
    };
    let config_bytes = canonical_tuf_json_bytes(&config)?;
    let config_digest = ContentDigest::sha256_of(&config_bytes);

    let layer_bytes = packaged.archive_bytes.clone();
    let layer_digest = packaged.artifact_digest.clone();
    let actual_layer_digest = ArtifactDigest::sha256_of(&layer_bytes);
    if actual_layer_digest != layer_digest {
        return Err(StoreError::DigestMismatch {
            subject: "PackagedModuleArtifact archive_bytes".to_owned(),
            expected: layer_digest.as_hex().to_owned(),
            actual: actual_layer_digest.as_hex().to_owned(),
        });
    }

    let config_descriptor = OciDescriptor {
        media_type: OMS_MODULE_CONFIG_MEDIA_TYPE.to_owned(),
        digest: format!("sha256:{}", config_digest.as_hex()),
        size: config_bytes.len() as u64,
        annotations: BTreeMap::new(),
    };

    let mut layer_annotations = BTreeMap::new();
    layer_annotations.insert(
        "org.opencontainers.image.title".to_owned(),
        format!(
            "{}-{}-{}.tar.gz",
            packaged.manifest.module_id,
            packaged.manifest.module_package_version,
            packaged.manifest.target_triple
        ),
    );
    let layer_descriptor = OciDescriptor {
        media_type: OMS_MODULE_LAYER_MEDIA_TYPE.to_owned(),
        digest: format!("sha256:{}", layer_digest.as_hex()),
        size: layer_bytes.len() as u64,
        annotations: layer_annotations,
    };

    let mut manifest_annotations = BTreeMap::new();
    manifest_annotations.insert(
        ANNOTATION_OMS_MODULE_ID.to_owned(),
        packaged.manifest.module_id.as_str().to_owned(),
    );
    manifest_annotations.insert(
        ANNOTATION_OMS_MODULE_VERSION.to_owned(),
        packaged.manifest.module_package_version.to_string(),
    );
    manifest_annotations.insert(
        ANNOTATION_OMS_TARGET_TRIPLE.to_owned(),
        packaged.manifest.target_triple.as_str().to_owned(),
    );
    manifest_annotations.insert(
        ANNOTATION_OMS_MANIFEST_SHA256.to_owned(),
        packaged.manifest_sha256.as_hex().to_owned(),
    );

    let manifest = OciImageManifest {
        schema_version: OCI_MANIFEST_SCHEMA_VERSION,
        media_type: Some(OCI_IMAGE_MANIFEST_MEDIA_TYPE.to_owned()),
        artifact_type: Some(OMS_MODULE_MANIFEST_MEDIA_TYPE.to_owned()),
        config: config_descriptor,
        layers: vec![layer_descriptor],
        annotations: manifest_annotations,
    };
    let _ = manifest.validate_and_locate_module_layer()?;

    let mut manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    manifest_bytes.push(b'\n');
    let manifest_digest = ContentDigest::sha256_of(&manifest_bytes);

    let archive_rel_path =
        RelativeResourcePath::parse(format!("blobs/sha256/{}.tar.gz", layer_digest.as_hex()))?;
    let _ = validate_relative_path_with_kernel(archive_rel_path.as_str(), &[])?;

    let signed_target = SignedTargetEntry {
        store_trust_root_id: trust_root_id.clone(),
        publisher_id: packaged.manifest.publisher_id.clone(),
        module_id: packaged.manifest.module_id.clone(),
        version: packaged.manifest.module_package_version.clone(),
        target_triple: packaged.manifest.target_triple.clone(),
        transport: packaged.manifest.transport,
        trust_class: packaged.manifest.trust_class,
        artifact_digest: layer_digest.clone(),
        archive_rel_path,
        entrypoint_rel_path: packaged.entrypoint_rel_path.clone(),
        manifest_sha256: packaged.manifest_sha256.clone(),
        requested_capabilities: packaged.requested_capabilities.clone(),
    };

    let attestation = OciAttestationEnvelope::sign(
        oci_repository,
        manifest_digest.clone(),
        signed_target.clone(),
        issued_at_unix_secs,
        signing_keypair,
    )?;
    let trust_root = OciTrustRoot::new(trust_root_id.clone(), signing_keypair.public_key_hex())?;

    Ok(OciModuleBundle {
        repository: oci_repository.to_owned(),
        config,
        config_bytes,
        config_digest,
        layer_bytes,
        layer_digest,
        manifest,
        manifest_bytes,
        manifest_digest,
        signed_target,
        attestation,
        trust_root,
    })
}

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

fn verify_tuf_catalog_quorum_at(
    catalog: &VerifiedTufCatalog,
    now_unix_secs: u64,
) -> Result<(), StoreError> {
    catalog.current_root.signed.validate()?;
    let root_id = &catalog.current_root.signed.store_trust_root_id;
    catalog.timestamp.signed.validate(root_id)?;
    catalog.snapshot.signed.validate(root_id)?;
    catalog.targets.signed.validate(root_id)?;

    // Enforce full role expiry (`now_unix_secs < expires_at`) across all 4 TUF roles.
    if now_unix_secs >= catalog.current_root.signed.expires_at_unix_secs {
        return Err(StoreError::StoreKernel(StoreKernelError::RootExpired));
    }
    if now_unix_secs >= catalog.timestamp.signed.expires_at_unix_secs
        || now_unix_secs >= catalog.snapshot.signed.expires_at_unix_secs
        || now_unix_secs >= catalog.targets.signed.expires_at_unix_secs
    {
        return Err(StoreError::StoreKernel(StoreKernelError::MetadataExpired));
    }

    let threshold = catalog.current_root.signed.threshold;
    if threshold == 0 {
        return Err(StoreError::StoreKernel(
            StoreKernelError::InvalidBootstrapRoot,
        ));
    }

    // Verify threshold Ed25519 signature quorums on root, timestamp, snapshot, and targets.
    let root_keys = catalog
        .current_root
        .signed
        .authorized_keys_for_role(TufRoleKind::Root)?;
    let valid_root_sigs = catalog.current_root.count_valid_signatures(&root_keys)?;
    if valid_root_sigs < threshold {
        return Err(StoreError::StoreKernel(
            StoreKernelError::InsufficientRoleSignatures,
        ));
    }

    let timestamp_keys = catalog
        .current_root
        .signed
        .authorized_keys_for_role(TufRoleKind::Timestamp)?;
    let valid_timestamp_sigs = catalog.timestamp.count_valid_signatures(&timestamp_keys)?;
    if valid_timestamp_sigs < threshold {
        return Err(StoreError::StoreKernel(
            StoreKernelError::InsufficientRoleSignatures,
        ));
    }

    let snapshot_keys = catalog
        .current_root
        .signed
        .authorized_keys_for_role(TufRoleKind::Snapshot)?;
    let valid_snapshot_sigs = catalog.snapshot.count_valid_signatures(&snapshot_keys)?;
    if valid_snapshot_sigs < threshold {
        return Err(StoreError::StoreKernel(
            StoreKernelError::InsufficientRoleSignatures,
        ));
    }

    let targets_keys = catalog
        .current_root
        .signed
        .authorized_keys_for_role(TufRoleKind::Targets)?;
    let valid_targets_sigs = catalog.targets.count_valid_signatures(&targets_keys)?;
    if valid_targets_sigs < threshold {
        return Err(StoreError::StoreKernel(
            StoreKernelError::InsufficientRoleSignatures,
        ));
    }

    // Enforce `timestamp -> snapshot -> targets` version and SHA-256 digest linkage.
    if catalog.snapshot.signed.version != catalog.timestamp.signed.snapshot_version {
        return Err(StoreError::StoreKernel(
            StoreKernelError::SnapshotVersionMismatch,
        ));
    }
    let snapshot_bytes = catalog.snapshot.to_pretty_json_bytes()?;
    let actual_snapshot_sha = ContentDigest::sha256_of(&snapshot_bytes);
    if actual_snapshot_sha != catalog.timestamp.signed.snapshot_sha256 {
        return Err(StoreError::DigestMismatch {
            subject: "TUF snapshot.json".to_owned(),
            expected: catalog.timestamp.signed.snapshot_sha256.as_hex().to_owned(),
            actual: actual_snapshot_sha.as_hex().to_owned(),
        });
    }

    if catalog.targets.signed.version != catalog.snapshot.signed.targets_version {
        return Err(StoreError::StoreKernel(
            StoreKernelError::TargetsVersionMismatch,
        ));
    }
    let targets_bytes = catalog.targets.to_pretty_json_bytes()?;
    let actual_targets_sha = ContentDigest::sha256_of(&targets_bytes);
    if actual_targets_sha != catalog.snapshot.signed.targets_sha256 {
        return Err(StoreError::DigestMismatch {
            subject: "TUF targets.json".to_owned(),
            expected: catalog.snapshot.signed.targets_sha256.as_hex().to_owned(),
            actual: actual_targets_sha.as_hex().to_owned(),
        });
    }

    Ok(())
}

fn strip_oci_scheme(raw: &str) -> Option<&str> {
    let (scheme, rest) = raw.split_at_checked("oci://".len())?;
    scheme.eq_ignore_ascii_case("oci://").then_some(rest)
}

fn validate_registry_authority(authority: &str, full_ref: &str) -> Result<(), StoreError> {
    if authority.is_empty() {
        return Err(StoreError::OciInvalidReference {
            reference: full_ref.to_owned(),
            reason: "OCI registry host must not be empty".to_owned(),
        });
    }
    if authority.contains('@') {
        return Err(StoreError::OciInvalidReference {
            reference: full_ref.to_owned(),
            reason: "OCI registry authority must not embed credentials".to_owned(),
        });
    }

    let probe_url = format!("https://{authority}/");
    let parsed = Url::parse(&probe_url).map_err(|error| StoreError::OciInvalidReference {
        reference: full_ref.to_owned(),
        reason: format!("invalid OCI registry host[:port] '{authority}': {error}"),
    })?;
    if parsed.host_str().is_none_or(str::is_empty)
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.path() != "/"
    {
        return Err(StoreError::OciInvalidReference {
            reference: full_ref.to_owned(),
            reason: format!("malformed OCI registry authority '{authority}'"),
        });
    }
    if let Some((_, port_str)) = authority.rsplit_once(':') {
        if !authority.ends_with(']') {
            let port: u16 = port_str
                .parse()
                .map_err(|_| StoreError::OciInvalidReference {
                    reference: full_ref.to_owned(),
                    reason: format!("invalid OCI registry port '{port_str}'"),
                })?;
            if port == 0 {
                return Err(StoreError::OciInvalidReference {
                    reference: full_ref.to_owned(),
                    reason: "OCI registry port must not be 0".to_owned(),
                });
            }
        }
    }
    Ok(())
}

fn validate_oci_repository_path(repo: &str, full_ref: &str) -> Result<(), StoreError> {
    if repo.is_empty() || !repo.contains('/') {
        return Err(StoreError::OciInvalidReference {
            reference: full_ref.to_owned(),
            reason: format!(
                "OCI repository '{repo}' must contain at least '<namespace>/<repo>' segments"
            ),
        });
    }
    validate_relative_path_with_kernel(repo, &[])?;

    for seg in repo.split('/') {
        if seg.is_empty() || !is_valid_oci_repo_segment(seg) {
            return Err(StoreError::OciInvalidReference {
                reference: full_ref.to_owned(),
                reason: format!(
                    "invalid OCI repository path segment '{seg}' (must match lowercase [a-z0-9]+([._-][a-z0-9]+)*)"
                ),
            });
        }
    }
    Ok(())
}

fn is_valid_oci_repo_segment(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    let (Some(first), Some(last)) = (bytes.first(), bytes.last()) else {
        return false;
    };
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return false;
    }
    if !last.is_ascii_lowercase() && !last.is_ascii_digit() {
        return false;
    }
    bytes.iter().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
    })
}

fn is_loopback_authority(authority: &str) -> bool {
    let probe_url = format!("http://{authority}/");
    let Ok(parsed) = Url::parse(&probe_url) else {
        return false;
    };
    match parsed.host() {
        Some(url::Host::Domain(dom)) => dom.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}
