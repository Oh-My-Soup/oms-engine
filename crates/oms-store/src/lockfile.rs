//! Resolution-only `oms.lock` parser and writer (RFC-0001 §5.2, R21, B5, Scenario 14).
//!
//! `oms.lock` records resolved immutable artifact digests and informational
//! `requested_capabilities` ONLY. It **NEVER** grants capabilities, configures
//! trust roots, or confers authority of any kind.
//!
//! Per-context lockfiles managed by [`crate::installer::StoreManager`] track
//! **activated** generations only: staging an ungranted generation leaves the
//! active context lockfile untouched until explicit activation succeeds.
//!
//! Any untrusted lockfile attempting to inject authority fields (`grants`,
//! `granted_capabilities`, `trust_roots`, `authority`, etc.) is rejected with
//! [`StoreError::UntrustedLockfileCannotGrantAuthority`].

use std::{
    collections::{HashMap, HashSet},
    ffi::OsStr,
    fs,
    path::Path,
};

use oms_contracts::{
    ArtifactDigest, CapabilitySpec, ContentDigest, ModuleId, ModuleIdentity, ModuleTransport,
    PublisherId, RelativeResourcePath, StoreTrustRootId, TargetTriple, TrustClass,
};
use oms_platform_fs_safe::ConfinedRoot;
use oms_platform_user::canonicalize;
use serde::{Deserialize, Serialize};

use crate::{error::StoreError, trust::SignedTargetEntry};

/// Current schema version of `oms.lock`.
const LOCKFILE_SCHEMA_VERSION: u32 = 1;

/// Maximum accepted size of `oms.lock` (16 MiB).
const MAX_LOCKFILE_BYTES: usize = 16 * 1024 * 1024;

/// Forbidden authority / trust-bootstrapping keys that MUST NEVER appear anywhere
/// in an untrusted `oms.lock` file (matched case-insensitively).
const FORBIDDEN_AUTHORITY_KEYS: &[&str] = &[
    "grants",
    "grant",
    "capability_grants",
    "granted_capabilities",
    "approved_capabilities",
    "approved_grants",
    "authority",
    "host_grants",
    "trust_roots",
    "trusted_roots",
    "public_keys",
    "dev_trust",
    "allow_untrusted",
    "auto_approve",
    "approval_ui",
    "brokers",
    "skip_verification",
];

/// Single resolved immutable module record inside `oms.lock`.
///
/// Strictly resolution-only: `requested_capabilities` is informational metadata
/// mirrored from the signed manifest and confers ZERO authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockedModuleEntry {
    pub store_trust_root_id: StoreTrustRootId,
    pub publisher_id: PublisherId,
    pub module_id: ModuleId,
    pub version: semver::Version,
    pub target_triple: TargetTriple,
    pub transport: ModuleTransport,
    pub trust_class: TrustClass,
    pub artifact_digest: ArtifactDigest,
    pub manifest_sha256: ContentDigest,
    pub entrypoint_rel_path: RelativeResourcePath,
    /// Informational capabilities requested by the module manifest.
    /// NEVER grants permissions; local approval in `HostGrantStore` is required.
    #[serde(default)]
    pub requested_capabilities: Vec<CapabilitySpec>,
}

impl LockedModuleEntry {
    /// Construct a resolution-only lock entry from a verified [`SignedTargetEntry`].
    pub fn from_signed_target(target: &SignedTargetEntry) -> Self {
        Self {
            store_trust_root_id: target.store_trust_root_id.clone(),
            publisher_id: target.publisher_id.clone(),
            module_id: target.module_id.clone(),
            version: target.version.clone(),
            target_triple: target.target_triple.clone(),
            transport: target.transport,
            trust_class: target.trust_class,
            artifact_digest: target.artifact_digest.clone(),
            manifest_sha256: target.manifest_sha256.clone(),
            entrypoint_rel_path: target.entrypoint_rel_path.clone(),
            requested_capabilities: target.requested_capabilities.clone(),
        }
    }

    /// Derive the cryptographically bound [`ModuleIdentity`] pinned by this lock entry.
    pub fn module_identity(&self) -> ModuleIdentity {
        ModuleIdentity {
            store_trust_root_id: self.store_trust_root_id.clone(),
            publisher_id: self.publisher_id.clone(),
            module_id: self.module_id.clone(),
            version: self.version.clone(),
            target_triple: self.target_triple.clone(),
            transport: self.transport,
            artifact_digest: self.artifact_digest.clone(),
        }
    }
}

/// Resolution-only `oms.lock` document (RFC-0001 §5.2, R21, B5).
///
/// Structurally incapable of representing or conferring capability grants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectLockfile {
    pub lockfile_version: u32,
    #[serde(default)]
    pub modules: Vec<LockedModuleEntry>,
}

impl Default for ProjectLockfile {
    fn default() -> Self {
        Self {
            lockfile_version: LOCKFILE_SCHEMA_VERSION,
            modules: Vec::new(),
        }
    }
}

impl ProjectLockfile {
    /// Create an empty v1 lockfile.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse and strictly validate an `oms.lock` TOML document.
    ///
    /// Rejects any injected authority/grant/trust-root field anywhere in the document
    /// with [`StoreError::UntrustedLockfileCannotGrantAuthority`].
    pub fn from_toml_str(input: &str) -> Result<Self, StoreError> {
        let raw_value: toml::Value = toml::from_str(input)
            .map_err(|error| StoreError::InvalidLockfile(format!("TOML parse error: {error}")))?;

        // Pass 1: Explicitly scan the entire TOML tree for any authority/grant spoofing fields
        // BEFORE typed deserialization so callers get the dedicated security error.
        scan_forbidden_authority_fields(&raw_value, "")?;

        // Pass 2: Strict typed deserialization (`deny_unknown_fields`).
        let lockfile: Self = raw_value.try_into().map_err(|error: toml::de::Error| {
            StoreError::InvalidLockfile(format!("invalid lockfile schema: {error}"))
        })?;

        lockfile.validate()?;
        Ok(lockfile)
    }

    /// Load and strictly validate an `oms.lock` file from disk.
    pub fn load_from_path(path: &Path) -> Result<Self, StoreError> {
        let meta = fs::symlink_metadata(path).map_err(|error| {
            StoreError::io(format!("lstat lockfile '{}'", path.display()), error)
        })?;
        if meta.file_type().is_symlink() {
            return Err(StoreError::InvalidLockfile(format!(
                "refusing symlink lockfile '{}'",
                path.display()
            )));
        }
        // A cloned repository can contain a lockfile of any size, or a FIFO in its place.
        let (Some(parent), Some(name)) = (path.parent(), path.file_name().and_then(OsStr::to_str))
        else {
            return Err(StoreError::InvalidLockfile(format!(
                "'{}' does not name a lockfile",
                path.display()
            )));
        };
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let real_parent = canonicalize(parent).map_err(|error| {
            StoreError::io(format!("resolve directory '{}'", parent.display()), error)
        })?;
        let read = ConfinedRoot::open(&real_parent)?.read_file_bounded(name, MAX_LOCKFILE_BYTES)?;
        if read.truncated {
            return Err(StoreError::InvalidLockfile(format!(
                "'{}' exceeds {MAX_LOCKFILE_BYTES} bytes",
                path.display()
            )));
        }
        let content = std::str::from_utf8(&read.bytes).map_err(|error| {
            StoreError::InvalidLockfile(format!("'{}' is not UTF-8: {error}", path.display()))
        })?;
        Self::from_toml_str(content)
    }

    /// Load an existing `oms.lock` file from disk, or create a new empty v1 lockfile
    /// when `path` does not yet exist.
    pub(crate) fn load_or_new(path: &Path) -> Result<Self, StoreError> {
        match fs::symlink_metadata(path) {
            Ok(_) => Self::load_from_path(path),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::new()),
            Err(error) => Err(StoreError::io(
                format!("lstat lockfile '{}'", path.display()),
                error,
            )),
        }
    }

    /// Validate schema version and reject duplicate or case-colliding module entries.
    pub fn validate(&self) -> Result<(), StoreError> {
        if self.lockfile_version != LOCKFILE_SCHEMA_VERSION {
            return Err(StoreError::InvalidLockfile(format!(
                "unsupported lockfile_version {}, expected {}",
                self.lockfile_version, LOCKFILE_SCHEMA_VERSION
            )));
        }

        let mut casing: HashMap<String, String> = HashMap::new();
        let mut seen: HashSet<(String, String)> = HashSet::new();
        for entry in &self.modules {
            let lower_mod = entry.module_id.as_str().to_lowercase();
            if let Some(prev) = casing.get(&lower_mod) {
                if prev != entry.module_id.as_str() {
                    return Err(StoreError::InvalidLockfile(format!(
                        "case-insensitive module_id collision in lockfile: '{}' vs '{}'",
                        entry.module_id, prev
                    )));
                }
            } else {
                casing.insert(lower_mod.clone(), entry.module_id.as_str().to_owned());
            }

            let key = (lower_mod, entry.target_triple.as_str().to_lowercase());
            if !seen.insert(key) {
                return Err(StoreError::InvalidLockfile(format!(
                    "duplicate lockfile entry for ({}, {})",
                    entry.module_id, entry.target_triple
                )));
            }
        }
        Ok(())
    }

    /// Upsert a resolved module entry (replacing any previous lock entry for the same
    /// `(module_id, target_triple)`) and maintain deterministic ordering.
    pub fn upsert_entry(&mut self, entry: LockedModuleEntry) {
        self.modules.retain(|existing| {
            !(existing.module_id == entry.module_id
                && existing.target_triple == entry.target_triple)
        });
        self.modules.push(entry);
        self.modules.sort_by(|left, right| {
            (
                left.module_id.as_str(),
                left.target_triple.as_str(),
                &left.version,
            )
                .cmp(&(
                    right.module_id.as_str(),
                    right.target_triple.as_str(),
                    &right.version,
                ))
        });
    }

    /// Look up the pinned entry for `(module_id, target_triple)`.
    pub fn find(
        &self,
        module_id: &str,
        target_triple: &TargetTriple,
    ) -> Option<&LockedModuleEntry> {
        self.modules.iter().find(|entry| {
            entry.module_id.as_str() == module_id && &entry.target_triple == target_triple
        })
    }

    /// Serialize to canonical TOML text.
    pub fn to_toml_string(&self) -> Result<String, StoreError> {
        self.validate()?;
        toml::to_string_pretty(self)
            .map_err(|error| StoreError::InvalidLockfile(format!("TOML serialize error: {error}")))
    }
}

fn scan_forbidden_authority_fields(value: &toml::Value, prefix: &str) -> Result<(), StoreError> {
    match value {
        toml::Value::Table(table) => {
            for (key, child) in table {
                let lower = key.to_ascii_lowercase();
                let full_path = if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}.{key}")
                };
                if FORBIDDEN_AUTHORITY_KEYS.iter().any(|&bad| bad == lower) {
                    return Err(StoreError::UntrustedLockfileCannotGrantAuthority {
                        field: full_path,
                    });
                }
                scan_forbidden_authority_fields(child, &full_path)?;
            }
        }
        toml::Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                let item_prefix = format!("{prefix}[{idx}]");
                scan_forbidden_authority_fields(item, &item_prefix)?;
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn a_huge_lockfile_is_not_read_to_its_end() {
        let root = TempDir::new().unwrap();
        let path = root.path().join("oms.lock");
        fs::write(&path, ProjectLockfile::new().to_toml_string().unwrap()).unwrap();
        assert_eq!(
            ProjectLockfile::load_from_path(&path).unwrap(),
            ProjectLockfile::new()
        );

        // A sparse file, which takes no space.
        let too_long = u64::try_from(MAX_LOCKFILE_BYTES + 1).unwrap();
        let file = fs::File::create(&path).unwrap();
        file.set_len(too_long).unwrap();
        drop(file);
        let error = ProjectLockfile::load_from_path(&path)
            .unwrap_err()
            .to_string();
        assert!(error.contains("exceeds"), "{error}");
    }
}
