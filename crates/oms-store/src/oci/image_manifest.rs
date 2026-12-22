//! OCI image manifest and module config documents.

use std::collections::BTreeMap;

use oms_contracts::{
    ArtifactDigest, ContentDigest, ModuleTransport, RelativeResourcePath, TargetTriple, TrustClass,
};
use serde::{Deserialize, Serialize};

use crate::error::StoreError;

/// Canonical OCI Image Manifest v1 schema version (`2`).
pub(super) const OCI_MANIFEST_SCHEMA_VERSION: u32 = 2;

/// Standard OCI Image Manifest v1 media type.
pub const OCI_IMAGE_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";

/// OMS v2 dedicated OCI module manifest media type / artifactType.
pub(super) const OMS_MODULE_MANIFEST_MEDIA_TYPE: &str =
    "application/vnd.oms.module.manifest.v1+json";

/// OMS v2 dedicated OCI module config blob media type.
pub const OMS_MODULE_CONFIG_MEDIA_TYPE: &str = "application/vnd.oms.module.config.v1+json";

/// Standard OCI v1.1 empty config descriptor media type.
const OCI_EMPTY_CONFIG_MEDIA_TYPE: &str = "application/vnd.oci.empty.v1+json";

/// Standard OCI Image Config v1 media type.
const OCI_IMAGE_CONFIG_MEDIA_TYPE: &str = "application/vnd.oci.image.config.v1+json";

/// OMS v2 `.tar.gz` module layer media type inside an OCI manifest.
pub const OMS_MODULE_LAYER_MEDIA_TYPE: &str = "application/vnd.oms.module.layer.v1.tar+gzip";

/// Standard OMS OCI manifest annotation keys.
pub(super) const ANNOTATION_OMS_MODULE_ID: &str = "org.ohmysoup.oms.module.id";

pub(super) const ANNOTATION_OMS_MODULE_VERSION: &str = "org.ohmysoup.oms.module.version";

pub(super) const ANNOTATION_OMS_TARGET_TRIPLE: &str = "org.ohmysoup.oms.module.target_triple";

pub(super) const ANNOTATION_OMS_MANIFEST_SHA256: &str = "org.ohmysoup.oms.module.manifest_sha256";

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
    fn parse_content_digest(&self) -> Result<ContentDigest, StoreError> {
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
    pub(super) fn parse_artifact_digest(&self) -> Result<ArtifactDigest, StoreError> {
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
    pub(super) fn validate_and_locate_module_layer(&self) -> Result<&OciDescriptor, StoreError> {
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
///
/// [`build_oci_module_bundle`]: super::build_oci_module_bundle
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
