//! Digest-pinned OCI references, and how a mutable tag becomes one.

use std::collections::BTreeMap;

use oms_contracts::{ArtifactDigest, ContentDigest, TargetTriple};
use serde::{Deserialize, Serialize};
use url::Url;

use super::attestation::OciAuthAnchor;
use crate::{
    clock::now_unix_secs,
    error::StoreError,
    tuf::{VerifiedTufCatalog, validate_relative_path_with_kernel},
};

/// Transport scheme policy used by [`OciStoreClient`] when translating `oci://<host[:port]>/...`
/// into OCI Distribution v2 HTTP(S) requests.
///
/// [`OciStoreClient`]: super::OciStoreClient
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
        catalog.verify_quorum_at(now_unix_secs)?;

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

    pub(super) fn manifest_url(&self, scheme: OciHttpScheme) -> Result<Url, StoreError> {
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

    pub(super) fn blob_url(
        &self,
        scheme: OciHttpScheme,
        blob_digest_hex: &str,
    ) -> Result<Url, StoreError> {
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

pub(super) fn validate_oci_repository_path(repo: &str, full_ref: &str) -> Result<(), StoreError> {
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
