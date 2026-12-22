//! Scoped Host HTTP & Credential Broker with redirect reauthorization
//! (RFC-0001 §4.3, R13, R19, B3, B5).
//!
//! Security guarantees enforced prior to any network I/O and on every redirect hop:
//! - Live epoch fencing (`lease_epoch`, `policy_epoch`, `capability_epoch`) via [`LiveEpochFence`].
//! - Scheme allow-list (`http`/`https` only) and rejection of embedded URL userinfo (`user:pass@host`).
//! - Anti-header-smuggling checks rejecting caller-supplied `Host` and credential headers when a
//!   [`SecretHandleId`] is in use.
//! - Transport-boundary credential injection strictly scoped to canonical `scheme://host:port`
//!   origins, segment-bounded path prefixes, and the [`CredentialBounds`] of the secret: provider
//!   instance and account, methods, widest redirect policy and expiry.
//! - Implicit redirects disabled (`reqwest::redirect::Policy::none()`) with explicit per-hop
//!   [`RedirectPolicy`] enforcement and secret-scope reauthorization.
//! - An error after a request may have reached the server is `TimedOut` or `ConnectionLost`, never
//!   a definite failure. That includes a response over the size limit.
//! - Diagnostic scrubbing through [`StreamingLiteralRedactor`] and registered secret literals so
//!   credentials never leak in error strings.

use std::{
    collections::{BTreeMap, HashMap},
    fmt,
    sync::{Arc, RwLock},
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::{
    CredentialScope, HttpBrokerRequest, HttpBrokerResponse, RedirectPolicy, SecretHandleId,
};
use oms_sdk::{HttpBrokerStreamResponse, HttpCredentialBroker, SdkError};
use reqwest::{
    Method,
    header::{HeaderName, HeaderValue, LOCATION},
};
use url::Url;

use crate::{
    credential_bounds::CredentialBounds,
    epochs::LiveEpochFence,
    redactor::{ProtectedSecret, StreamingLiteralRedactor, redact_whole},
};

/// Maximum redirect hops followed when permitted by [`RedirectPolicy`].
pub const DEFAULT_MAX_REDIRECTS: u8 = 3;

/// Default response body size cap (16 MiB) preventing unbounded memory growth.
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Default request timeout when `req.timeout_ms == 0` (30 seconds).
pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;

/// Default header name used when `req.secret_handle` is `Some(_)` and `req.credential_header` is `None`.
pub const DEFAULT_CREDENTIAL_HEADER: &str = "authorization";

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
        let normalized_origins = allowed_origins
            .into_iter()
            .map(|origin| parse_canonical_origin(&origin))
            .collect::<Result<Vec<_>, _>>()?;
        validate_path_prefixes(&allowed_path_prefixes)?;
        Ok(Self {
            handle,
            secret_value: secret_value.into(),
            allowed_origins: normalized_origins,
            allowed_path_prefixes,
            bounds: CredentialBounds::default(),
        })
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

/// Extract and validate the canonical `scheme://host:port` origin of a parsed HTTP(S) [`Url`].
///
/// Rejects non-HTTP(S) schemes and any embedded userinfo (`user:pass@host`).
pub fn canonical_origin(url: &Url) -> Result<String, SdkError> {
    match url.scheme() {
        "http" | "https" => {}
        other => {
            return Err(SdkError::CapabilityDenied(format!(
                "unsupported URL scheme '{other}'; only http and https are permitted"
            )));
        }
    }

    if !url.username().is_empty() || url.password().is_some() {
        return Err(SdkError::CapabilityDenied(
            "embedded URL userinfo (user:pass@host) is forbidden".to_owned(),
        ));
    }

    let host = url
        .host_str()
        .ok_or_else(|| SdkError::InvalidArgument("URL is missing a host".to_owned()))?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| SdkError::InvalidArgument("URL is missing a resolvable port".to_owned()))?;

    Ok(format!("{}://{}:{}", url.scheme(), host, port))
}

/// Parse and canonicalize an origin string into exact `scheme://host:port` form.
///
/// Rejects non-HTTP(S) schemes, embedded userinfo, non-root paths, queries, and fragments.
pub fn parse_canonical_origin(raw: &str) -> Result<String, SdkError> {
    let url = Url::parse(raw)
        .map_err(|err| SdkError::InvalidArgument(format!("invalid origin '{raw}': {err}")))?;
    let origin = canonical_origin(&url)?;
    if (url.path() != "" && url.path() != "/") || url.query().is_some() || url.fragment().is_some()
    {
        return Err(SdkError::InvalidArgument(format!(
            "origin '{raw}' must not include a path, query, or fragment"
        )));
    }
    Ok(origin)
}

fn validate_path_prefixes(prefixes: &[String]) -> Result<(), SdkError> {
    for prefix in prefixes {
        if !prefix.starts_with('/') {
            return Err(SdkError::InvalidArgument(format!(
                "allowed path prefix '{prefix}' must start with '/'"
            )));
        }
    }
    Ok(())
}

fn contains_encoded_path_traversal(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c")
}

/// Check whether a URL path is inside one of `allowed_prefixes`. An empty list allows every path.
///
/// A prefix matches whole segments: `/v1` allows `/v1` and `/v1/chat`, but not `/v10`. A prefix
/// that does not start with `/` matches nothing. If the list is not empty, a path with a `..`
/// segment or a percent-encoded `.`, `/` or `\` must equal an entry, because a server can decode
/// it to a path outside the prefix.
pub fn path_matches_prefixes(path: &str, allowed_prefixes: &[String]) -> bool {
    if allowed_prefixes.is_empty() {
        return true;
    }
    if path.starts_with('/') && allowed_prefixes.iter().any(|allowed| allowed == path) {
        return true;
    }
    if contains_encoded_path_traversal(path) || path.split('/').any(|seg| seg == "..") {
        return false;
    }

    allowed_prefixes.iter().any(|prefix| {
        if !prefix.starts_with('/') {
            return false;
        }
        if prefix == "/" || prefix.ends_with('/') {
            path.starts_with(prefix.as_str())
        } else {
            path.starts_with(prefix.as_str()) && path.as_bytes().get(prefix.len()) == Some(&b'/')
        }
    })
}

fn authorize_url_for_secret(
    url: &Url,
    target_origin: &str,
    entry: &BrokerSecretEntry,
) -> Result<(), SdkError> {
    let origin_allowed = entry.allowed_origins.iter().any(|allowed| {
        parse_canonical_origin(allowed).is_ok_and(|canonical| canonical == target_origin)
    });

    if !origin_allowed {
        return Err(SdkError::CapabilityDenied(format!(
            "secret handle '{}' is not authorized for origin '{}'",
            entry.handle, target_origin
        )));
    }

    if !path_matches_prefixes(url.path(), &entry.allowed_path_prefixes) {
        return Err(SdkError::CapabilityDenied(format!(
            "secret handle '{}' is not authorized for path '{}' on origin '{}'",
            entry.handle,
            url.path(),
            target_origin
        )));
    }

    Ok(())
}

/// Check one hop of a request against everything that the secret is bound to.
fn authorize_hop(
    entry: &BrokerSecretEntry,
    url: &Url,
    origin: &str,
    method: &Method,
    scope: Option<&CredentialScope>,
    redirect_policy: &RedirectPolicy,
) -> Result<(), SdkError> {
    authorize_url_for_secret(url, origin, entry)?;
    entry
        .bounds
        .authorize(&entry.handle, scope, method.as_str(), redirect_policy)
}

fn is_scope_narrowed(old: &BrokerSecretEntry, new: &BrokerSecretEntry) -> bool {
    // Narrowed if any previously allowed origin is removed.
    if old
        .allowed_origins
        .iter()
        .any(|orig| !new.allowed_origins.contains(orig))
    {
        return true;
    }
    // Narrowed if previously unrestricted paths become restricted, or any previously
    // allowed path prefix is no longer covered by the new prefixes.
    if old.allowed_path_prefixes.is_empty() && !new.allowed_path_prefixes.is_empty() {
        return true;
    }
    if old
        .allowed_path_prefixes
        .iter()
        .any(|old_prefix| !path_matches_prefixes(old_prefix, &new.allowed_path_prefixes))
    {
        return true;
    }
    old.bounds.is_narrowed_by(&new.bounds)
}

/// Scoped Host HTTP Credential Broker implementing [`oms_sdk::HttpCredentialBroker`].
///
/// Never follows HTTP redirects automatically (`reqwest::redirect::Policy::none()`) and enforces
/// live epoch fencing, anti-header-smuggling checks, origin/path allow-lists, and per-hop
/// redirect reauthorization.
#[derive(Clone)]
pub struct ScopedHttpCredentialBroker {
    client: reqwest::Client,
    epochs: LiveEpochFence,
    secrets: Arc<RwLock<HashMap<SecretHandleId, BrokerSecretEntry>>>,
    redactor: Arc<RwLock<Option<StreamingLiteralRedactor>>>,
    max_redirects: u8,
    max_response_bytes: usize,
}

#[expect(
    clippy::missing_fields_in_debug,
    reason = "secrets and the redactor are shown only as a count and a flag so no credential reaches debug output, and the HTTP client holds no broker state"
)]
impl fmt::Debug for ScopedHttpCredentialBroker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let secret_count = self.secrets.read().map_or_default(|guard| guard.len());
        let has_redactor = self.redactor.read().is_ok_and(|guard| guard.is_some());
        f.debug_struct("ScopedHttpCredentialBroker")
            .field("epochs", &self.epochs)
            .field("secret_count", &secret_count)
            .field("has_redactor", &has_redactor)
            .field("max_redirects", &self.max_redirects)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

impl ScopedHttpCredentialBroker {
    /// Create a new [`ScopedHttpCredentialBroker`] backed by a `reqwest::Client` that strictly
    /// disables implicit redirect following (`Policy::none()`) and ambient env proxy hijacking.
    pub fn new(epochs: LiveEpochFence) -> Result<Self, SdkError> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .map_err(|err| {
                SdkError::Internal(format!("failed to construct HTTP broker client: {err}"))
            })?;

        Ok(Self {
            client,
            epochs,
            secrets: Arc::new(RwLock::new(HashMap::new())),
            redactor: Arc::new(RwLock::new(None)),
            max_redirects: DEFAULT_MAX_REDIRECTS,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        })
    }

    /// Attach an optional [`StreamingLiteralRedactor`] for scrubbing diagnostic error excerpts.
    pub fn with_redactor(self, redactor: StreamingLiteralRedactor) -> Self {
        self.set_redactor(Some(redactor));
        self
    }

    /// Override the maximum number of authorized redirect hops (default: [`DEFAULT_MAX_REDIRECTS`]).
    pub fn with_max_redirects(mut self, max_redirects: u8) -> Self {
        self.max_redirects = max_redirects;
        self
    }

    /// Override the maximum response body size in bytes (default: [`DEFAULT_MAX_RESPONSE_BYTES`]).
    pub fn with_max_response_bytes(mut self, max_response_bytes: usize) -> Self {
        self.max_response_bytes = max_response_bytes;
        self
    }

    /// Update or clear the diagnostic [`StreamingLiteralRedactor`] at runtime.
    pub fn set_redactor(&self, redactor: Option<StreamingLiteralRedactor>) {
        let mut guard = self
            .redactor
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = redactor;
    }

    /// Register (or replace) a scoped secret entry in the broker registry.
    ///
    /// All `allowed_origins` are validated and normalized to canonical `scheme://host:port` form.
    /// If overwriting an existing handle narrows its origins, paths or bounds, monotonically
    /// bumps `capability_epoch` on [`LiveEpochFence`] so in-flight requests are fenced.
    pub fn register_secret(&self, mut entry: BrokerSecretEntry) -> Result<(), SdkError> {
        entry.allowed_origins = entry
            .allowed_origins
            .iter()
            .map(|origin| parse_canonical_origin(origin))
            .collect::<Result<Vec<_>, _>>()?;
        validate_path_prefixes(&entry.allowed_path_prefixes)?;

        let narrowed = {
            let mut guard = self
                .secrets
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let prev = guard.insert(entry.handle.clone(), entry.clone());
            prev.as_ref()
                .is_some_and(|old| is_scope_narrowed(old, &entry))
        };
        if narrowed {
            self.epochs.bump_capability()?;
        }
        Ok(())
    }

    /// Revoke a previously registered secret handle and bump `capability_epoch` if it existed.
    /// Returns `true` if the handle existed.
    pub fn revoke_secret(&self, handle: &SecretHandleId) -> bool {
        let removed = {
            let mut guard = self
                .secrets
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.remove(handle).is_some()
        };
        if removed {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the bump fails only when the u64 epoch is exhausted, and the removed handle is already denied because every hop looks it up again"
            )]
            let _ = self.epochs.bump_capability();
        }
        removed
    }

    /// Borrow the shared [`LiveEpochFence`] enforced by this broker.
    pub fn epochs(&self) -> &LiveEpochFence {
        &self.epochs
    }

    /// Scrub a response body and return a bounded UTF-8 diagnostic excerpt guaranteed not to
    /// contain registered broker secrets or configured [`StreamingLiteralRedactor`] literals,
    /// even if a secret straddles the `max_bytes` truncation boundary.
    pub fn scrubbed_error_excerpt(&self, resp: &HttpBrokerResponse, max_bytes: usize) -> String {
        let mut bytes = resp.body.clone();

        if let Some(ref redactor) = *self
            .redactor
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            bytes = redactor.redact_bytes(&bytes);
        }

        let registered_secrets = self.registered_protected_secrets();
        if !registered_secrets.is_empty() {
            if let Ok(scrubbed) = redact_whole(&registered_secrets, &bytes) {
                bytes = scrubbed;
            }
        }

        if bytes.len() > max_bytes {
            bytes.truncate(max_bytes);
        }
        String::from_utf8_lossy(&bytes).into_owned()
    }

    fn registered_protected_secrets(&self) -> Vec<ProtectedSecret> {
        let guard = self
            .secrets
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .values()
            .filter(|entry| !entry.secret_value.is_empty())
            .map(|entry| {
                ProtectedSecret::new(
                    entry.handle.as_str(),
                    entry.secret_value.as_bytes().to_vec(),
                    b"[REDACTED]".to_vec(),
                )
            })
            .collect()
    }

    /// Scrub a diagnostic string through both the configured [`StreamingLiteralRedactor`] (if any)
    /// and all currently registered secret values so secrets never leak into error logs.
    pub fn scrub_diagnostic(&self, text: &str) -> String {
        let mut bytes = text.as_bytes().to_vec();

        if let Some(ref redactor) = *self
            .redactor
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            bytes = redactor.redact_bytes(&bytes);
        }

        let registered_secrets = self.registered_protected_secrets();
        if !registered_secrets.is_empty() {
            if let Ok(scrubbed) = redact_whole(&registered_secrets, &bytes) {
                bytes = scrubbed;
            }
        }

        String::from_utf8_lossy(&bytes).into_owned()
    }

    fn lookup_secret(&self, handle: &SecretHandleId) -> Option<BrokerSecretEntry> {
        let guard = self
            .secrets
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.get(handle).cloned()
    }
}

fn validate_caller_headers(
    headers: &BTreeMap<String, String>,
    injected_cred_header: Option<&HeaderName>,
) -> Result<Vec<(HeaderName, HeaderValue)>, SdkError> {
    let mut validated = Vec::with_capacity(headers.len());

    for (raw_name, raw_value) in headers {
        let header_name = HeaderName::from_bytes(raw_name.as_bytes()).map_err(|err| {
            SdkError::InvalidArgument(format!("invalid HTTP header name '{raw_name}': {err}"))
        })?;
        let lower = header_name.as_str();

        if matches!(lower, "host" | "transfer-encoding" | "content-length") {
            return Err(SdkError::CapabilityDenied(format!(
                "caller-supplied '{lower}' header is forbidden by HTTP broker"
            )));
        }

        if let Some(cred_header) = injected_cred_header {
            if lower == "authorization"
                || lower == "proxy-authorization"
                || lower == "x-api-key"
                || lower == "cookie"
                || lower == cred_header.as_str()
            {
                return Err(SdkError::CapabilityDenied(format!(
                    "caller-supplied credential header '{lower}' is forbidden when secret_handle is used"
                )));
            }
        }

        let header_value = HeaderValue::from_str(raw_value).map_err(|err| {
            SdkError::InvalidArgument(format!("invalid HTTP header value for '{lower}': {err}"))
        })?;
        validated.push((header_name, header_value));
    }

    Ok(validated)
}

impl ScopedHttpCredentialBroker {
    /// Execute epoch fencing, secret-scope authorization, anti-smuggling checks, and explicit
    /// redirect reauthorization, returning the live `reqwest::Response` positioned at the body.
    ///
    /// When `streaming` is `true`, `timeout` bounds connection/response-header wait (and each
    /// subsequent chunk read) rather than cutting off long streaming generations mid-flight.
    async fn send_authorized_request(
        &self,
        req: HttpBrokerRequest,
        streaming: bool,
    ) -> Result<
        (
            reqwest::Response,
            u16,
            BTreeMap<String, String>,
            String,
            u8,
            Duration,
        ),
        SdkError,
    > {
        // 1. Validate live epoch fence BEFORE any URL parsing or network I/O (R13, B3).
        self.epochs
            .validate(req.lease_epoch, req.policy_epoch, req.capability_epoch)?;

        // 2. Validate HTTP method.
        if req.method.is_empty() {
            return Err(SdkError::InvalidArgument(
                "HTTP method must not be empty".to_owned(),
            ));
        }
        let initial_method = Method::from_bytes(req.method.as_bytes()).map_err(|err| {
            SdkError::InvalidArgument(format!("invalid HTTP method '{}': {err}", req.method))
        })?;

        // 3. Parse and validate URL (HTTP/HTTPS only, zero embedded userinfo).
        let initial_url = Url::parse(&req.url).map_err(|err| {
            SdkError::InvalidArgument(
                self.scrub_diagnostic(&format!("invalid HTTP request URL: {err}")),
            )
        })?;
        let initial_origin = canonical_origin(&initial_url)?;

        // 4. Determine credential header & enforce anti-header-smuggling checks.
        let cred_header_name: Option<HeaderName> = if req.secret_handle.is_some() {
            let cred_header_raw = req
                .credential_header
                .as_deref()
                .unwrap_or(DEFAULT_CREDENTIAL_HEADER);
            if cred_header_raw.is_empty() {
                return Err(SdkError::InvalidArgument(
                    "credential_header must not be empty when secret_handle is set".to_owned(),
                ));
            }
            let header_name =
                HeaderName::from_bytes(cred_header_raw.as_bytes()).map_err(|err| {
                    SdkError::InvalidArgument(format!(
                        "invalid credential_header '{cred_header_raw}': {err}"
                    ))
                })?;
            if matches!(
                header_name.as_str(),
                "host"
                    | "cookie"
                    | "content-length"
                    | "transfer-encoding"
                    | "connection"
                    | "upgrade"
                    | "te"
            ) {
                return Err(SdkError::CapabilityDenied(format!(
                    "forbidden credential_header '{}' rejected by HTTP broker",
                    header_name.as_str()
                )));
            }
            Some(header_name)
        } else {
            None
        };

        let caller_headers = validate_caller_headers(&req.headers, cred_header_name.as_ref())?;

        // Validate secret presence, scope, and header format before entering the hop loop.
        let secret_binding: Option<(SecretHandleId, HeaderName, String)> =
            if let (Some(ref handle), Some(cred_name)) = (&req.secret_handle, cred_header_name) {
                let entry = self.lookup_secret(handle).ok_or_else(|| {
                    SdkError::CapabilityDenied(format!(
                        "unknown or revoked secret handle '{handle}'"
                    ))
                })?;

                authorize_hop(
                    &entry,
                    &initial_url,
                    &initial_origin,
                    &initial_method,
                    req.credential_scope.as_ref(),
                    &req.redirect_policy,
                )?;

                let prefix = req.credential_prefix.as_deref().unwrap_or("").to_owned();
                let combined = format!("{prefix}{}", entry.secret_value);
                let _ = HeaderValue::from_str(&combined).map_err(|_| {
                    SdkError::InvalidArgument(
                        "injected credential header value contains invalid HTTP header bytes"
                            .to_owned(),
                    )
                })?;

                Some((handle.clone(), cred_name, prefix))
            } else {
                None
            };

        let timeout = Duration::from_millis(if req.timeout_ms == 0 {
            DEFAULT_TIMEOUT_MS
        } else {
            req.timeout_ms
        });

        let mut current_url = initial_url;
        let mut current_method = initial_method;
        let mut current_body = req.body;
        let mut dropped_body_headers = false;
        let mut redirect_count: u8 = 0;

        loop {
            // Revalidate live epochs prior to every network hop.
            self.epochs
                .validate(req.lease_epoch, req.policy_epoch, req.capability_epoch)?;

            let current_origin = canonical_origin(&current_url)?;
            let hop_cred: Option<(HeaderName, HeaderValue)> =
                if let Some((ref handle, ref cred_name, ref prefix)) = secret_binding {
                    // Re-fetch live secret entry on EVERY hop so revocations or scope
                    // narrowings take effect immediately before sending any hop.
                    let entry = self.lookup_secret(handle).ok_or_else(|| {
                        SdkError::CapabilityDenied(format!(
                            "unknown or revoked secret handle '{handle}'"
                        ))
                    })?;
                    authorize_hop(
                        &entry,
                        &current_url,
                        &current_origin,
                        &current_method,
                        req.credential_scope.as_ref(),
                        &req.redirect_policy,
                    )?;
                    let combined = format!("{prefix}{}", entry.secret_value);
                    let cred_value = HeaderValue::from_str(&combined).map_err(|_| {
                        SdkError::InvalidArgument(
                            "injected credential header value contains invalid HTTP header bytes"
                                .to_owned(),
                        )
                    })?;
                    Some((cred_name.clone(), cred_value))
                } else {
                    None
                };

            let mut builder = self
                .client
                .request(current_method.clone(), current_url.clone());
            if !streaming {
                builder = builder.timeout(timeout);
            }

            for (name, value) in &caller_headers {
                if dropped_body_headers
                    && matches!(name.as_str(), "content-length" | "content-type")
                {
                    continue;
                }
                builder = builder.header(name, value);
            }

            if let Some((ref cred_name, ref cred_value)) = hop_cred {
                builder = builder.header(cred_name, cred_value);
            }

            if !current_body.is_empty() {
                builder = builder.body(current_body.clone());
            }

            let response = if streaming {
                tokio::time::timeout(timeout, builder.send())
                    .await
                    .map_err(|_| {
                        SdkError::TimedOut(self.scrub_diagnostic(&format!(
                            "HTTP broker timed out awaiting response headers from {}",
                            current_url.origin().ascii_serialization()
                        )))
                    })?
            } else {
                builder.send().await
            }
            .map_err(|err| {
                let message = self.scrub_diagnostic(&format!(
                    "HTTP broker transport error for {}: {err}",
                    current_url.origin().ascii_serialization()
                ));
                // After a redirect, the server has already handled the first request.
                if redirect_count == 0 && (err.is_connect() || err.is_builder()) {
                    SdkError::Internal(message)
                } else {
                    lost_response(&err, message)
                }
            })?;

            let status = response.status().as_u16();
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                match &req.redirect_policy {
                    RedirectPolicy::DenyAll => {
                        return Err(SdkError::CapabilityDenied(
                            "HTTP redirect denied by RedirectPolicy::DenyAll".to_owned(),
                        ));
                    }
                    RedirectPolicy::SameOriginOnly | RedirectPolicy::AllowListedOrigins { .. } => {
                        if redirect_count >= self.max_redirects {
                            return Err(SdkError::CapabilityDenied(format!(
                                "HTTP redirect limit ({}) exceeded",
                                self.max_redirects
                            )));
                        }

                        let location_raw = response
                            .headers()
                            .get(LOCATION)
                            .and_then(|value| value.to_str().ok())
                            .map(str::trim)
                            .filter(|location| !location.is_empty())
                            .ok_or_else(|| {
                                SdkError::CapabilityDenied(
                                    "HTTP redirect missing valid Location header".to_owned(),
                                )
                            })?;

                        let next_url = current_url.join(location_raw).map_err(|err| {
                            SdkError::CapabilityDenied(self.scrub_diagnostic(&format!(
                                "HTTP redirect Location URL could not be resolved: {err}"
                            )))
                        })?;

                        let next_origin = canonical_origin(&next_url)?;

                        match &req.redirect_policy {
                            RedirectPolicy::SameOriginOnly => {
                                if next_origin != current_origin {
                                    return Err(SdkError::CapabilityDenied(format!(
                                        "cross-origin redirect denied: '{current_origin}' -> '{next_origin}'"
                                    )));
                                }
                            }
                            RedirectPolicy::AllowListedOrigins { origins } => {
                                let allowed_by_policy = origins.iter().any(|allowed| {
                                    parse_canonical_origin(allowed)
                                        .is_ok_and(|canonical| canonical == next_origin)
                                });
                                if !allowed_by_policy {
                                    return Err(SdkError::CapabilityDenied(format!(
                                        "redirect to unauthorized origin '{next_origin}' denied by RedirectPolicy::AllowListedOrigins"
                                    )));
                                }
                            }
                            RedirectPolicy::DenyAll => {
                                return Err(SdkError::CapabilityDenied(
                                    "HTTP redirect denied by RedirectPolicy::DenyAll".to_owned(),
                                ));
                            }
                        }

                        // Standard HTTP redirect method handling.
                        let becomes_get = status == 303
                            || ((status == 301 || status == 302) && current_method == Method::POST);
                        if becomes_get {
                            current_method = Method::GET;
                        }

                        // Re-fetch live secret entry & reauthorize redirect target on EVERY hop.
                        if let Some((ref handle, _, _)) = secret_binding {
                            let entry = self.lookup_secret(handle).ok_or_else(|| {
                                SdkError::CapabilityDenied(format!(
                                    "unknown or revoked secret handle '{handle}'"
                                ))
                            })?;
                            authorize_hop(
                                &entry,
                                &next_url,
                                &next_origin,
                                &current_method,
                                req.credential_scope.as_ref(),
                                &req.redirect_policy,
                            )?;
                        }

                        if becomes_get {
                            current_body.clear();
                            dropped_body_headers = true;
                        }

                        current_url = next_url;
                        redirect_count = redirect_count.saturating_add(1);
                        continue;
                    }
                }
            }

            let mut resp_headers = BTreeMap::new();
            for (name, value) in response.headers() {
                let key = name.as_str().to_owned();
                let val = String::from_utf8_lossy(value.as_bytes()).into_owned();
                resp_headers
                    .entry(key)
                    .and_modify(|existing: &mut String| {
                        existing.push_str(", ");
                        existing.push_str(&val);
                    })
                    .or_insert(val);
            }

            return Ok((
                response,
                status,
                resp_headers,
                current_url.to_string(),
                redirect_count,
                timeout,
            ));
        }
    }
}

/// Error of a request that the server may have received and carried out (RFC-0001 §2.2 rule 3).
fn lost_response(error: &reqwest::Error, message: String) -> SdkError {
    if error.is_timeout() {
        SdkError::TimedOut(message)
    } else {
        SdkError::connection_lost(message)
    }
}

#[async_trait]
impl HttpCredentialBroker for ScopedHttpCredentialBroker {
    async fn execute_http(&self, req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        let (mut response, status, headers, final_url, redirect_count, _timeout) =
            self.send_authorized_request(req, false).await?;

        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|err| {
            let message =
                self.scrub_diagnostic(&format!("HTTP broker failed reading response body: {err}"));
            lost_response(&err, message)
        })? {
            if body.len().saturating_add(chunk.len()) > self.max_response_bytes {
                return Err(SdkError::connection_lost(format!(
                    "HTTP response body exceeded broker limit of {} bytes",
                    self.max_response_bytes
                )));
            }
            body.extend_from_slice(&chunk);
        }

        Ok(HttpBrokerResponse {
            status,
            headers,
            body,
            final_url,
            redirect_count,
        })
    }

    async fn execute_http_stream(
        &self,
        req: HttpBrokerRequest,
    ) -> Result<HttpBrokerStreamResponse, SdkError> {
        let (mut response, status, headers, final_url, redirect_count, idle_timeout) =
            self.send_authorized_request(req, true).await?;

        let (tx, rx) = tokio::sync::mpsc::channel(32);
        let max_bytes = self.max_response_bytes;
        let secrets = Arc::clone(&self.secrets);
        let redactor = Arc::clone(&self.redactor);

        tokio::spawn(async move {
            let scrub = |raw: &str| -> String {
                let mut text = {
                    let guard = redactor
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let Some(active) = &*guard {
                        String::from_utf8_lossy(&active.redact_bytes(raw.as_bytes())).into_owned()
                    } else {
                        raw.to_owned()
                    }
                };
                let literals: Vec<ProtectedSecret> = {
                    let guard = secrets
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard
                        .values()
                        .filter(|entry| !entry.secret_value.is_empty())
                        .map(|entry| {
                            ProtectedSecret::new(
                                entry.handle.to_string(),
                                entry.secret_value.as_bytes().to_vec(),
                                b"[REDACTED]".to_vec(),
                            )
                        })
                        .collect()
                };
                if !literals.is_empty() {
                    if let Ok(scrubbed) = redact_whole(&literals, text.as_bytes()) {
                        text = String::from_utf8_lossy(&scrubbed).into_owned();
                    }
                }
                text
            };

            let mut total_bytes: usize = 0;
            loop {
                // A cancelled turn drops the receiver, which must close the connection at once.
                let next_chunk = tokio::select! {
                    () = tx.closed() => break,
                    chunk = tokio::time::timeout(idle_timeout, response.chunk()) => chunk,
                };
                match next_chunk {
                    Ok(Ok(Some(chunk))) => {
                        total_bytes = total_bytes.saturating_add(chunk.len());
                        if total_bytes > max_bytes {
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "send fails only when the stream consumer is gone, and the task ends right after"
                            )]
                            let _ = tx
                                .send(Err(SdkError::connection_lost(format!(
                                    "HTTP streaming response exceeded broker limit of {max_bytes} bytes"
                                ))))
                                .await;
                            break;
                        }
                        if tx.send(Ok(chunk.to_vec())).await.is_err() {
                            break;
                        }
                    }
                    Ok(Ok(None)) => break,
                    Ok(Err(err)) => {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "send fails only when the stream consumer is gone, and the task ends right after"
                        )]
                        let _ = tx
                            .send(Err(lost_response(
                                &err,
                                scrub(&format!(
                                    "HTTP broker failed reading streaming chunk: {err}"
                                )),
                            )))
                            .await;
                        break;
                    }
                    Err(_) => {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "send fails only when the stream consumer is gone, and the task ends right after"
                        )]
                        let _ = tx
                            .send(Err(SdkError::TimedOut(format!(
                                "HTTP broker stream idle timeout after {}ms",
                                idle_timeout.as_millis()
                            ))))
                            .await;
                        break;
                    }
                }
            }
        });

        Ok(HttpBrokerStreamResponse {
            status,
            headers,
            final_url,
            redirect_count,
            chunks: rx,
        })
    }
}
