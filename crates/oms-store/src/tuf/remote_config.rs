//! Location and limits of a remote TUF repository.

use oms_contracts::StoreTrustRootId;
use serde::{Deserialize, Serialize};
use url::Url;

use super::{bootstrap::TufBootstrapRoot, kernel_checks::validate_relative_path_with_kernel};
use crate::error::StoreError;

/// Default maximum byte size of any TUF JSON metadata file (`16 MiB`).
pub const DEFAULT_TUF_MAX_METADATA_BYTES: usize = 16 * 1024 * 1024;

/// Default HTTP request timeout for TUF remote fetches (`15s`).
pub const DEFAULT_TUF_REQUEST_TIMEOUT_MS: u64 = 15_000;

/// Phase 2 TUF Remote Store Configuration (RFC-0001 §5.1, R20).
///
/// Requires an independently bootstrapped [`TufBootstrapRoot`] and an `http://` or `https://`
/// repository base URL. Non-TUF mutable store URIs (`git://`, `ssh://`, `oci://`, `ftp://`,
/// `s3://`, `git@...`) strictly fail closed with [`StoreError::RemoteMutableStoreDisabledUntilTuf`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TufRemoteStoreConfig {
    pub trust_root_id: StoreTrustRootId,
    pub repository_url: String,
    pub bootstrap_root: TufBootstrapRoot,
    pub offline: bool,
    pub max_metadata_bytes: usize,
    pub request_timeout_ms: u64,
}

impl TufRemoteStoreConfig {
    /// Construct and validate a Phase 2 TUF remote store configuration.
    pub fn new(
        trust_root_id: StoreTrustRootId,
        repository_url: impl Into<String>,
        bootstrap_root: TufBootstrapRoot,
    ) -> Result<Self, StoreError> {
        let raw_url = repository_url.into();
        let normalized_url = validate_tuf_http_repository_url(&raw_url)?;
        if trust_root_id != bootstrap_root.trust_root_id {
            return Err(StoreError::InvalidTrustRoot(format!(
                "TufRemoteStoreConfig trust_root_id '{}' does not match bootstrap_root '{}'",
                trust_root_id, bootstrap_root.trust_root_id
            )));
        }
        bootstrap_root.validate_structure_and_quorum()?;

        Ok(Self {
            trust_root_id,
            repository_url: normalized_url,
            bootstrap_root,
            offline: false,
            max_metadata_bytes: DEFAULT_TUF_MAX_METADATA_BYTES,
            request_timeout_ms: DEFAULT_TUF_REQUEST_TIMEOUT_MS,
        })
    }

    /// Enable or disable explicit offline mode (uses cached metadata & artifacts in
    /// [`TufStateStore`] with zero network I/O, while strictly enforcing `now < expires_at`
    /// through `oms_store_kernel::TufVerifierState`).
    ///
    /// [`TufStateStore`]: super::TufStateStore
    pub fn with_offline(mut self, offline: bool) -> Self {
        self.offline = offline;
        self
    }

    /// Override the maximum accepted byte length for any TUF JSON metadata file.
    pub fn with_max_metadata_bytes(mut self, max_metadata_bytes: usize) -> Self {
        self.max_metadata_bytes = max_metadata_bytes;
        self
    }

    /// Override the per-request HTTP timeout in milliseconds.
    pub fn with_request_timeout_ms(mut self, request_timeout_ms: u64) -> Self {
        self.request_timeout_ms = request_timeout_ms;
        self
    }

    /// Join a relative TUF metadata or artifact path onto `self.repository_url`.
    pub fn endpoint_url(&self, rel_path: &str) -> Result<Url, StoreError> {
        validate_relative_path_with_kernel(rel_path, &[])?;
        let base = Url::parse(&self.repository_url).map_err(|error| StoreError::TufTransport {
            url: self.repository_url.clone(),
            reason: format!("invalid repository URL: {error}"),
        })?;
        base.join(rel_path)
            .map_err(|error| StoreError::TufTransport {
                url: format!("{}{rel_path}", self.repository_url),
                reason: format!("failed to join relative TUF path '{rel_path}': {error}"),
            })
    }
}

pub(super) fn validate_tuf_http_repository_url(raw: &str) -> Result<String, StoreError> {
    // Non-TUF mutable VCS / container / transport schemes ALWAYS fail closed under R20.
    const NON_TUF_MUTABLE_PREFIXES: &[&str] = &[
        "git://",
        "ssh://",
        "git+http://",
        "git+https://",
        "git+ssh://",
        "oci://",
        "ftp://",
        "ftps://",
        "s3://",
        "ws://",
        "wss://",
    ];

    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    if NON_TUF_MUTABLE_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        return Err(StoreError::RemoteMutableStoreDisabledUntilTuf {
            uri: trimmed.to_owned(),
        });
    }
    if !trimmed.starts_with('/') && !trimmed.starts_with('.') {
        if let Some((before_colon, after_colon)) = trimmed.split_once(':') {
            if before_colon.contains('@') && !before_colon.contains('/') && !after_colon.is_empty()
            {
                return Err(StoreError::RemoteMutableStoreDisabledUntilTuf {
                    uri: trimmed.to_owned(),
                });
            }
        }
    }

    let mut parsed = Url::parse(trimmed).map_err(|error| StoreError::TufTransport {
        url: trimmed.to_owned(),
        reason: format!("invalid HTTP(S) TUF repository URL: {error}"),
    })?;

    match parsed.scheme() {
        "http" | "https" => {}
        _ => {
            return Err(StoreError::RemoteMutableStoreDisabledUntilTuf {
                uri: trimmed.to_owned(),
            });
        }
    }

    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(StoreError::TufTransport {
            url: trimmed.to_owned(),
            reason: "TUF repository URL must include a non-empty host".to_owned(),
        });
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(StoreError::TufTransport {
            url: trimmed.to_owned(),
            reason: "TUF repository URL must not embed credentials".to_owned(),
        });
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(StoreError::TufTransport {
            url: trimmed.to_owned(),
            reason: "TUF repository base URL must not contain query or fragment components"
                .to_owned(),
        });
    }

    // Ensure trailing `/` on the base path so `Url::join("timestamp.json")` appends cleanly.
    if !parsed.path().ends_with('/') {
        let new_path = format!("{}/", parsed.path());
        parsed.set_path(&new_path);
    }

    Ok(parsed.into())
}
