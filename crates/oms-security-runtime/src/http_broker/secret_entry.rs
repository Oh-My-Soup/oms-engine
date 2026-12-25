//! A secret of the broker, with the requests that it may be used for.

use std::fmt;

use oms_contracts::{CredentialScope, RedirectPolicy, SecretHandleId};
use oms_sdk::SdkError;
use reqwest::Method;
use url::Url;

use super::origins::{parse_canonical_origin, path_matches_prefixes, validate_path_prefixes};
use crate::{
    credential_bounds::CredentialBounds,
    redactor::{MIN_REDACTED_KEY_BYTES, ProtectedSecret},
};

/// Registered broker secret entry binding an opaque [`SecretHandleId`] to its raw secret value
/// and authorized destination origins / path prefixes.
///
/// Implements a custom [`fmt::Debug`] that **never** prints `secret_value`.
#[derive(Clone, PartialEq, Eq)]
pub struct BrokerSecretEntry {
    pub handle: SecretHandleId,
    pub secret_value: String,
    /// Canonical `scheme://host:port` origins authorized to receive this credential.
    pub allowed_origins: Vec<String>,
    /// Allowed URL path prefixes on the authorized origins (empty means any path on allowed origins).
    pub allowed_path_prefixes: Vec<String>,
    /// Provider instance, account, methods, redirects and expiry that the secret is bound to.
    pub bounds: CredentialBounds,
}

impl BrokerSecretEntry {
    /// Construct and validate a [`BrokerSecretEntry`], normalizing all `allowed_origins` to
    /// canonical `scheme://host:port` form.
    ///
    /// The entry refuses every redirect, and is not bound to a provider instance, account, method
    /// or time yet. A host that registers a real credential should bind it with the `with_*`
    /// methods.
    pub fn new(
        handle: SecretHandleId,
        secret_value: impl Into<String>,
        allowed_origins: Vec<String>,
        allowed_path_prefixes: Vec<String>,
    ) -> Result<Self, SdkError> {
        let mut entry = Self {
            handle,
            secret_value: secret_value.into(),
            allowed_origins,
            allowed_path_prefixes,
            bounds: CredentialBounds::default(),
        };
        entry.normalize()?;
        Ok(entry)
    }

    /// Bring the origins into canonical form and check the path prefixes. Both are public fields,
    /// so the broker does this again when it registers the entry.
    pub(super) fn normalize(&mut self) -> Result<(), SdkError> {
        for origin in &mut self.allowed_origins {
            *origin = parse_canonical_origin(origin)?;
        }
        validate_path_prefixes(&self.allowed_path_prefixes)
    }

    /// Accept only requests that name this provider instance and account.
    pub fn with_credential_scope(mut self, scope: CredentialScope) -> Self {
        self.bounds.scope = Some(scope);
        self
    }

    /// Accept only these HTTP methods, given in upper case. A redirect that changes the method is
    /// checked too.
    pub fn with_allowed_methods<I, M>(mut self, methods: I) -> Self
    where
        I: IntoIterator<Item = M>,
        M: Into<String>,
    {
        self.bounds.allowed_methods = methods.into_iter().map(Into::into).collect();
        self
    }

    /// Accept requests with this redirect policy or a stricter one.
    pub fn with_max_redirect_policy(mut self, policy: RedirectPolicy) -> Self {
        self.bounds.max_redirect_policy = policy;
        self
    }

    /// Refuse the secret from this time on.
    pub fn with_expires_at_unix_ms(mut self, expires_at_unix_ms: u64) -> Self {
        self.bounds.expires_at_unix_ms = Some(expires_at_unix_ms);
        self
    }

    /// Check one hop of a request against everything that the secret is bound to. `origin` is the
    /// canonical origin of `url`.
    pub(super) fn authorize_hop(
        &self,
        url: &Url,
        origin: &str,
        method: &Method,
        scope: Option<&CredentialScope>,
        redirect_policy: &RedirectPolicy,
    ) -> Result<(), SdkError> {
        if !self.allowed_origins.iter().any(|allowed| allowed == origin) {
            return Err(SdkError::CapabilityDenied(format!(
                "secret handle '{}' is not authorized for origin '{origin}'",
                self.handle
            )));
        }
        if !path_matches_prefixes(url.path(), &self.allowed_path_prefixes) {
            return Err(SdkError::CapabilityDenied(format!(
                "secret handle '{}' is not authorized for path '{}' on origin '{origin}'",
                self.handle,
                url.path()
            )));
        }
        self.bounds
            .authorize(&self.handle, scope, method.as_str(), redirect_policy)
    }

    /// Whether `new` refuses a request that `self` allows.
    pub(super) fn is_narrowed_by(&self, new: &Self) -> bool {
        let origins_narrowed = self
            .allowed_origins
            .iter()
            .any(|origin| !new.allowed_origins.contains(origin));
        // An empty list allows every path.
        let paths_narrowed = (self.allowed_path_prefixes.is_empty()
            && !new.allowed_path_prefixes.is_empty())
            || self
                .allowed_path_prefixes
                .iter()
                .any(|prefix| !path_matches_prefixes(prefix, &new.allowed_path_prefixes));
        origins_narrowed || paths_narrowed || self.bounds.is_narrowed_by(&new.bounds)
    }

    /// Rule that hides the secret in diagnostics. `None` for an empty secret.
    pub(super) fn redaction_rule(&self) -> Option<ProtectedSecret> {
        (!self.secret_value.is_empty()).then(|| {
            ProtectedSecret::new(
                self.handle.as_str(),
                self.secret_value.as_bytes(),
                b"[REDACTED]".as_slice(),
            )
        })
    }

    /// Rule suitable for automatic protection in an attached [`crate::StreamingLiteralRedactor`].
    ///
    /// Placeholder secrets shorter than [`MIN_REDACTED_KEY_BYTES`] remain scrubbed from broker
    /// diagnostics via [`Self::redaction_rule`], but are not installed into shared streaming
    /// redactors where short literals such as `"local"` would garble ordinary text.
    pub(super) fn stream_redaction_rule(&self) -> Option<ProtectedSecret> {
        (self.secret_value.len() >= MIN_REDACTED_KEY_BYTES)
            .then(|| self.redaction_rule())
            .flatten()
    }
}

impl fmt::Debug for BrokerSecretEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrokerSecretEntry")
            .field("handle", &self.handle)
            .field("secret_value", &"<REDACTED>")
            .field("secret_len", &self.secret_value.len())
            .field("allowed_origins", &self.allowed_origins)
            .field("allowed_path_prefixes", &self.allowed_path_prefixes)
            .field("bounds", &self.bounds)
            .finish()
    }
}
