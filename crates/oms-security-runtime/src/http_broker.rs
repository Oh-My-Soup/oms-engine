//! Scoped Host HTTP & Credential Broker with redirect reauthorization
//! (RFC-0001 §4.3, R13, R19, B3, B5).
//!
//! Security guarantees enforced prior to any network I/O and on every redirect hop:
//! - Live epoch fencing (`lease_epoch`, `policy_epoch`, `capability_epoch`) via [`LiveEpochFence`].
//! - Scheme allow-list (`http`/`https` only) and rejection of embedded URL userinfo (`user:pass@host`).
//! - Anti-header-smuggling checks rejecting caller-supplied `Host` and credential headers when a
//!   [`SecretHandleId`] is in use.
//! - Transport-boundary credential injection strictly scoped to canonical `scheme://host:port`
//!   origins, segment-bounded path prefixes, and the [`CredentialBounds`](crate::CredentialBounds)
//!   of the secret: provider instance and account, methods, widest redirect policy and expiry.
//! - Implicit redirects disabled (`reqwest::redirect::Policy::none()`) with explicit per-hop
//!   [`RedirectPolicy`] enforcement and secret-scope
//!   reauthorization. Credential headers that a caller has set itself are not sent on to another
//!   origin.
//! - An error after a request may have reached the server is `TimedOut` or `ConnectionLost`, never
//!   a definite failure. That includes a response over the size limit.
//! - Diagnostic scrubbing through [`StreamingLiteralRedactor`] and registered secret literals so
//!   credentials never leak in error strings.

use std::{
    collections::HashMap,
    fmt,
    net::SocketAddr,
    sync::{Arc, PoisonError, RwLock},
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::{HttpBrokerRequest, HttpBrokerResponse, RedirectPolicy, SecretHandleId};
use oms_sdk::{
    HttpBrokerStreamResponse, HttpCredentialBroker, PinnedHttpBodyWriter, PinnedHttpResponseHead,
    PinnedHttpResponseStream, PinnedHttpStreamError, SdkError,
};
use reqwest::Response;
use tokio::{sync::mpsc, time::Instant};
use url::{Host, Url};

use self::request::{AuthorizedResponse, lost_response};
use crate::{
    epochs::LiveEpochFence,
    redactor::{ProtectedSecret, RedactorError, StreamingLiteralRedactor, redact_whole},
};

mod origins;
mod request;
mod secret_entry;

pub use self::{
    origins::{canonical_origin, parse_canonical_origin, path_matches_prefixes},
    secret_entry::BrokerSecretEntry,
};

/// Maximum redirect hops followed when permitted by [`oms_contracts::RedirectPolicy`].
pub const DEFAULT_MAX_REDIRECTS: u8 = 3;

/// Default response body size cap (16 MiB) preventing unbounded memory growth.
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Default request timeout when `req.timeout_ms == 0` (30 seconds).
pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;

/// Default header name used when `req.secret_handle` is `Some(_)` and `req.credential_header` is `None`.
pub const DEFAULT_CREDENTIAL_HEADER: &str = "authorization";

/// Chunks of a streamed response that can wait for the consumer.
const STREAM_QUEUE_CHUNKS: usize = 32;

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

    /// Attach an optional [`StreamingLiteralRedactor`] for scrubbing diagnostic error excerpts and
    /// automatically protecting registered broker secrets (at least
    /// [`crate::MIN_REDACTED_KEY_BYTES`] bytes long) across all clones of that redactor.
    ///
    /// Fails closed with [`RedactorError`] if any already-registered secret cannot be protected
    /// into `redactor` (for example, if it exceeds [`crate::MAX_PROTECTED_SECRET_BYTES`]).
    pub fn with_redactor(self, redactor: StreamingLiteralRedactor) -> Result<Self, RedactorError> {
        self.set_redactor(Some(redactor))?;
        Ok(self)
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

    /// Update or clear the attached [`StreamingLiteralRedactor`] at runtime.
    ///
    /// When `Some(redactor)` is attached, every secret already registered in this broker (with
    /// length at least [`crate::MIN_REDACTED_KEY_BYTES`]) is immediately protected into `redactor`
    /// so clones of that redactor automatically redact them. Fails closed with [`RedactorError`]
    /// without attaching `redactor` or partially mutating its rules if any registered secret
    /// cannot be protected (for example, if it exceeds [`crate::MAX_PROTECTED_SECRET_BYTES`]).
    pub fn set_redactor(
        &self,
        redactor: Option<StreamingLiteralRedactor>,
    ) -> Result<(), RedactorError> {
        let mut redactor_guard = self
            .redactor
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(ref active) = redactor {
            let rules: Vec<ProtectedSecret> = self
                .secrets
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .values()
                .filter_map(BrokerSecretEntry::stream_redaction_rule)
                .collect();
            active.protect_all(rules)?;
        }
        *redactor_guard = redactor;
        Ok(())
    }

    /// Register (or replace) a scoped secret entry in the broker registry.
    ///
    /// All `allowed_origins` are validated and normalized to canonical `scheme://host:port` form.
    /// When a [`StreamingLiteralRedactor`] is attached, any secret of at least
    /// [`crate::MIN_REDACTED_KEY_BYTES`] bytes is automatically protected into that shared
    /// redactor before insertion (failing closed if the literal exceeds the redactor's maximum
    /// protected secret bound). If overwriting an existing handle narrows its origins, paths or
    /// bounds, monotonically bumps `capability_epoch` on [`LiveEpochFence`] so in-flight requests
    /// are fenced.
    pub fn register_secret(&self, mut entry: BrokerSecretEntry) -> Result<(), SdkError> {
        entry.normalize()?;
        let narrowed = {
            let redactor_guard = self.redactor.read().unwrap_or_else(PoisonError::into_inner);
            if let (Some(redactor), Some(rule)) =
                (redactor_guard.as_ref(), entry.stream_redaction_rule())
            {
                redactor.protect(rule).map_err(|err| {
                    SdkError::InvalidArgument(format!(
                        "failed to protect registered broker secret in streaming redactor: {err}"
                    ))
                })?;
            }
            let mut guard = self.secrets.write().unwrap_or_else(PoisonError::into_inner);
            let narrowed = guard
                .get(&entry.handle)
                .is_some_and(|old| old.is_narrowed_by(&entry));
            guard.insert(entry.handle.clone(), entry);
            narrowed
        };
        if narrowed {
            self.epochs.bump_capability()?;
        }
        Ok(())
    }

    /// Revoke a previously registered secret handle and bump `capability_epoch` if it existed.
    /// Returns `true` if the handle existed.
    pub fn revoke_secret(&self, handle: &SecretHandleId) -> bool {
        let removed = self
            .secrets
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(handle)
            .is_some();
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
        let mut bytes = self.scrub(&resp.body);
        bytes.truncate(max_bytes);
        String::from_utf8_lossy(&bytes).into_owned()
    }

    /// Scrub a diagnostic string through both the configured [`StreamingLiteralRedactor`] (if any)
    /// and all currently registered secret values so secrets never leak into error logs.
    pub fn scrub_diagnostic(&self, text: &str) -> String {
        String::from_utf8_lossy(&self.scrub(text.as_bytes())).into_owned()
    }

    fn scrub(&self, input: &[u8]) -> Vec<u8> {
        let redacted = self
            .redactor
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|redactor| redactor.redact_bytes(input));
        let rules: Vec<ProtectedSecret> = self
            .secrets
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .filter_map(BrokerSecretEntry::redaction_rule)
            .collect();
        // Only an empty rule is an error, and there is none. Text that was not scrubbed must not
        // get out in any case.
        redact_whole(&rules, redacted.as_deref().unwrap_or(input))
            .unwrap_or_else(|error| error.to_string().into_bytes())
    }

    fn lookup_secret(&self, handle: &SecretHandleId) -> Option<BrokerSecretEntry> {
        self.secrets
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(handle)
            .cloned()
    }
}

#[async_trait]
impl HttpCredentialBroker for ScopedHttpCredentialBroker {
    async fn execute_http(&self, req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        let authorized = self
            .send_authorized_request_with_client(&self.client, req, false)
            .await?;
        self.read_bounded_response(authorized).await
    }

    async fn execute_http_pinned(
        &self,
        req: HttpBrokerRequest,
        pinned_addrs: &[SocketAddr],
    ) -> Result<HttpBrokerResponse, SdkError> {
        // Validate live epoch fence BEFORE any URL/address inspection or client construction.
        self.validate_epochs(&req)?;

        if pinned_addrs.is_empty() {
            return Err(SdkError::InvalidArgument(
                "execute_http_pinned requires at least one pinned socket address".to_owned(),
            ));
        }

        if matches!(
            req.redirect_policy,
            RedirectPolicy::AllowListedOrigins { .. }
        ) {
            return Err(SdkError::CapabilityDenied(
                "execute_http_pinned denies cross-origin redirect policies because pinned socket addresses only cover the initial host"
                    .to_owned(),
            ));
        }

        let url = Url::parse(&req.url).map_err(|err| {
            SdkError::InvalidArgument(
                self.scrub_diagnostic(&format!("invalid HTTP request URL: {err}")),
            )
        })?;
        let _origin = canonical_origin(&url)?;
        let expected_port = url.port_or_known_default().ok_or_else(|| {
            SdkError::InvalidArgument("URL is missing a resolvable port".to_owned())
        })?;
        let host = url
            .host()
            .ok_or_else(|| SdkError::InvalidArgument("URL is missing a host".to_owned()))?;

        validate_pinned_addrs(&host, expected_port, pinned_addrs)?;

        let mut client_builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy();
        if let Host::Domain(domain) = host {
            client_builder = client_builder.resolve_to_addrs(domain, pinned_addrs);
        }
        let pinned_client = client_builder.build().map_err(|err| {
            SdkError::Internal(self.scrub_diagnostic(&format!(
                "failed to construct pinned HTTP broker client: {err}"
            )))
        })?;

        let authorized = self
            .send_authorized_request_with_client(&pinned_client, req, false)
            .await?;
        self.read_bounded_response(authorized).await
    }

    fn supports_pinned_http_stream(&self) -> bool {
        true
    }

    async fn execute_http_pinned_stream(
        &self,
        req: HttpBrokerRequest,
        pinned_addrs: &[SocketAddr],
        max_response_bytes: usize,
    ) -> Result<PinnedHttpResponseStream, SdkError> {
        // Match buffered pinned dispatch validation before constructing a transport.
        self.validate_epochs(&req)?;
        if pinned_addrs.is_empty() {
            return Err(SdkError::InvalidArgument(
                "execute_http_pinned_stream requires at least one pinned socket address".to_owned(),
            ));
        }
        if matches!(
            req.redirect_policy,
            RedirectPolicy::AllowListedOrigins { .. }
        ) {
            return Err(SdkError::CapabilityDenied(
                "execute_http_pinned_stream denies cross-origin redirect policies because pinned socket addresses only cover the initial host"
                    .to_owned(),
            ));
        }

        let url = Url::parse(&req.url).map_err(|err| {
            SdkError::InvalidArgument(
                self.scrub_diagnostic(&format!("invalid HTTP request URL: {err}")),
            )
        })?;
        let _origin = canonical_origin(&url)?;
        let expected_port = url.port_or_known_default().ok_or_else(|| {
            SdkError::InvalidArgument("URL is missing a resolvable port".to_owned())
        })?;
        let host = url
            .host()
            .ok_or_else(|| SdkError::InvalidArgument("URL is missing a host".to_owned()))?;
        validate_pinned_addrs(&host, expected_port, pinned_addrs)?;

        let mut client_builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy();
        if let Host::Domain(domain) = host {
            client_builder = client_builder.resolve_to_addrs(domain, pinned_addrs);
        }
        let pinned_client = client_builder.build().map_err(|err| {
            SdkError::Internal(self.scrub_diagnostic(&format!(
                "failed to construct pinned HTTP broker client: {err}"
            )))
        })?;

        let timeout = Duration::from_millis(if req.timeout_ms == 0 {
            DEFAULT_TIMEOUT_MS
        } else {
            req.timeout_ms
        });
        let deadline = Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(Instant::now);
        let authorized = tokio::time::timeout_at(
            deadline,
            self.send_authorized_request_with_client(&pinned_client, req, true),
        )
        .await
        .map_err(|_| {
            SdkError::TimedOut(format!(
                "pinned HTTP request exceeded absolute deadline of {}ms",
                timeout.as_millis()
            ))
        })??;
        let AuthorizedResponse {
            response,
            headers,
            final_url,
            final_method,
            redirect_count,
            ..
        } = authorized;
        let head = PinnedHttpResponseHead {
            status: response.status().as_u16(),
            headers,
            final_url,
            redirect_count,
        };
        let effective_limit = self.max_response_bytes.min(max_response_bytes);
        let (writer, stream) = if final_method == reqwest::Method::HEAD {
            PinnedHttpResponseStream::channel_without_body(
                head,
                effective_limit,
                STREAM_QUEUE_CHUNKS,
            )
        } else {
            PinnedHttpResponseStream::channel(head, effective_limit, STREAM_QUEUE_CHUNKS)
        };
        if !writer.is_closed() {
            tokio::spawn(
                self.clone()
                    .forward_pinned_chunks(response, deadline, writer),
            );
        }
        Ok(stream)
    }

    async fn execute_http_stream(
        &self,
        req: HttpBrokerRequest,
    ) -> Result<HttpBrokerStreamResponse, SdkError> {
        let AuthorizedResponse {
            response,
            headers,
            final_url,
            redirect_count,
            timeout,
            ..
        } = self
            .send_authorized_request_with_client(&self.client, req, true)
            .await?;
        let status = response.status().as_u16();
        let (tx, chunks) = mpsc::channel(STREAM_QUEUE_CHUNKS);
        tokio::spawn(self.clone().forward_chunks(response, timeout, tx));
        Ok(HttpBrokerStreamResponse {
            status,
            headers,
            final_url,
            redirect_count,
            chunks,
        })
    }
}

fn validate_pinned_addrs(
    host: &Host<&str>,
    expected_port: u16,
    pinned_addrs: &[SocketAddr],
) -> Result<(), SdkError> {
    for addr in pinned_addrs {
        if addr.ip().is_unspecified() {
            return Err(SdkError::InvalidArgument(format!(
                "pinned socket address '{addr}' must not use an unspecified IP"
            )));
        }
        if addr.port() != expected_port {
            return Err(SdkError::InvalidArgument(format!(
                "pinned socket address '{addr}' port {} does not match request URL port {expected_port}",
                addr.port()
            )));
        }
        match host {
            Host::Ipv4(ip4) if addr.ip() != std::net::IpAddr::V4(*ip4) => {
                return Err(SdkError::InvalidArgument(format!(
                    "pinned socket address '{addr}' does not match IPv4 literal URL host '{ip4}'"
                )));
            }
            Host::Ipv6(ip6) if addr.ip() != std::net::IpAddr::V6(*ip6) => {
                return Err(SdkError::InvalidArgument(format!(
                    "pinned socket address '{addr}' does not match IPv6 literal URL host '{ip6}'"
                )));
            }
            Host::Domain("") => {
                return Err(SdkError::InvalidArgument(
                    "URL domain host must not be empty".to_owned(),
                ));
            }
            Host::Domain(_) | Host::Ipv4(_) | Host::Ipv6(_) => {}
        }
    }
    Ok(())
}

impl ScopedHttpCredentialBroker {
    async fn read_bounded_response(
        &self,
        authorized: AuthorizedResponse,
    ) -> Result<HttpBrokerResponse, SdkError> {
        let AuthorizedResponse {
            mut response,
            headers,
            final_url,
            redirect_count,
            ..
        } = authorized;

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
            status: response.status().as_u16(),
            headers,
            body,
            final_url,
            redirect_count,
        })
    }

    /// Pass on the body of `response` chunk by chunk, until it ends, fails, is too long, or nobody
    /// wants it any more.
    async fn forward_chunks(
        self,
        mut response: Response,
        idle_timeout: Duration,
        tx: mpsc::Sender<Result<Vec<u8>, SdkError>>,
    ) {
        let mut total_bytes: usize = 0;
        let error = loop {
            // A cancelled turn drops the receiver, which must close the connection at once.
            let next_chunk = tokio::select! {
                () = tx.closed() => return,
                chunk = tokio::time::timeout(idle_timeout, response.chunk()) => chunk,
            };
            match next_chunk {
                Ok(Ok(Some(chunk))) => {
                    total_bytes = total_bytes.saturating_add(chunk.len());
                    if total_bytes > self.max_response_bytes {
                        break SdkError::connection_lost(format!(
                            "HTTP streaming response exceeded broker limit of {} bytes",
                            self.max_response_bytes
                        ));
                    }
                    if tx.send(Ok(chunk.to_vec())).await.is_err() {
                        return;
                    }
                }
                Ok(Ok(None)) => return,
                Ok(Err(err)) => {
                    let message = self.scrub_diagnostic(&format!(
                        "HTTP broker failed reading streaming chunk: {err}"
                    ));
                    break lost_response(&err, message);
                }
                Err(_) => {
                    break SdkError::TimedOut(format!(
                        "HTTP broker stream idle timeout after {}ms",
                        idle_timeout.as_millis()
                    ));
                }
            }
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the send fails only when the consumer of the stream is gone"
        )]
        let _ = tx.send(Err(error)).await;
    }

    /// Forward a pinned response directly into the source-bounded writer. Every source chunk is
    /// admitted before it is copied into the queue, and no further upstream read is started after
    /// the consumer closes, the absolute deadline expires, or a framing/size error terminates the
    /// writer.
    async fn forward_pinned_chunks(
        self,
        mut response: Response,
        deadline: Instant,
        mut writer: PinnedHttpBodyWriter,
    ) {
        loop {
            if writer.is_closed() {
                return;
            }
            let next = tokio::select! {
                () = writer.closed() => return,
                chunk = tokio::time::timeout_at(deadline, response.chunk()) => chunk,
            };
            match next {
                Ok(Ok(Some(chunk))) => {
                    match tokio::time::timeout_at(deadline, writer.send_chunk(&chunk)).await {
                        Ok(Ok(true)) => {}
                        Ok(Ok(false) | Err(_)) => {
                            drop(response);
                            return;
                        }
                        Err(_) => {
                            drop(response);
                            let _send_before_deadline = tokio::time::timeout_at(
                                deadline,
                                writer.send_error(PinnedHttpStreamError::TimedOut(
                                    "pinned HTTP response exceeded its absolute deadline"
                                        .to_owned(),
                                )),
                            )
                            .await;
                            return;
                        }
                    }
                }
                Ok(Ok(None)) => {
                    drop(response);
                    if tokio::time::timeout_at(deadline, writer.finish())
                        .await
                        .is_err()
                    {
                        // Dropping without End fails closed at the consumer. The absolute
                        // deadline has already elapsed, so do not wait on backpressure.
                    }
                    return;
                }
                Ok(Err(err)) => {
                    let message = self.scrub_diagnostic(&format!(
                        "HTTP broker failed reading pinned streaming chunk: {err}"
                    ));
                    drop(response);
                    let _send_before_deadline = tokio::time::timeout_at(
                        deadline,
                        writer.send_error(PinnedHttpStreamError::Sdk(lost_response(&err, message))),
                    )
                    .await;
                    return;
                }
                Err(_) => {
                    drop(response);
                    let _send_before_deadline = tokio::time::timeout_at(
                        deadline,
                        writer.send_error(PinnedHttpStreamError::TimedOut(
                            "pinned HTTP response exceeded its absolute deadline".to_owned(),
                        )),
                    )
                    .await;
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redactor::{DEFAULT_MAX_PATTERN_BYTES, MAX_PROTECTED_SECRET_BYTES};

    fn secret_entry(handle: &str, value: &str) -> BrokerSecretEntry {
        BrokerSecretEntry::new(
            SecretHandleId::new(handle).unwrap(),
            value,
            vec!["https://api.example.com".to_owned()],
            vec!["/v1".to_owned()],
        )
        .unwrap()
    }

    fn redact_in_chunks(
        redactor: &StreamingLiteralRedactor,
        input: &[u8],
        chunk_size: usize,
    ) -> Vec<u8> {
        let mut stream = redactor.clone();
        let mut out = Vec::new();
        for chunk in input.chunks(chunk_size) {
            out.extend_from_slice(&stream.push_chunk(chunk));
        }
        out.extend_from_slice(&stream.finish());
        out
    }

    #[test]
    fn secrets_registered_before_attaching_redactor_are_redacted_by_redactor_clones() {
        let pre_secret = "sk-preexisting-broker-secret-0123456789";

        // 1. Register before `with_redactor`.
        let broker_with = ScopedHttpCredentialBroker::new(LiveEpochFence::initial()).unwrap();
        broker_with
            .register_secret(secret_entry("pre-with", pre_secret))
            .unwrap();
        let redactor_with = StreamingLiteralRedactor::with_default_limit(Vec::new()).unwrap();
        let clone_with = redactor_with.clone();
        let _broker_with = broker_with.with_redactor(redactor_with).unwrap();

        let payload = format!("leaked token={pre_secret} end");
        assert_eq!(
            clone_with.redact_bytes(payload.as_bytes()),
            b"leaked token=[REDACTED] end"
        );
        assert_eq!(
            redact_in_chunks(&clone_with, payload.as_bytes(), 5),
            b"leaked token=[REDACTED] end"
        );

        // 2. Register before `set_redactor(Some(...))`.
        let second_secret = "oauth-preexisting-set-redactor-9876543210";
        let broker_set = ScopedHttpCredentialBroker::new(LiveEpochFence::initial()).unwrap();
        broker_set
            .register_secret(secret_entry("pre-set", second_secret))
            .unwrap();
        let redactor_set = StreamingLiteralRedactor::with_default_limit(Vec::new()).unwrap();
        let clone_set = redactor_set.clone();
        broker_set.set_redactor(Some(redactor_set)).unwrap();

        let second_payload = format!("header Bearer {second_secret} ok");
        assert_eq!(
            clone_set.redact_bytes(second_payload.as_bytes()),
            b"header Bearer [REDACTED] ok"
        );
        assert_eq!(
            redact_in_chunks(&clone_set, second_payload.as_bytes(), 3),
            b"header Bearer [REDACTED] ok"
        );
    }

    #[test]
    fn secrets_registered_after_attaching_redactor_are_immediately_redacted_by_prior_clones() {
        let shared_redactor = StreamingLiteralRedactor::with_default_limit(Vec::new()).unwrap();
        let prior_clone = shared_redactor.clone();
        let mut live_stream = shared_redactor.clone();

        let broker = ScopedHttpCredentialBroker::new(LiveEpochFence::initial())
            .unwrap()
            .with_redactor(shared_redactor)
            .unwrap();

        // Simulate initial `oms-auth` token registration after broker + redactor wiring.
        let oauth_v1 = "oauth-codex-access-v1-112233445566";
        broker
            .register_secret(secret_entry("codex-oauth", oauth_v1))
            .unwrap();
        assert_eq!(
            prior_clone.redact_bytes(format!("tok={oauth_v1}").as_bytes()),
            b"tok=[REDACTED]"
        );

        // Simulate an active stream that starts before a token refresh and Copilot session exchange.
        let mut streamed = live_stream.push_chunk(b"prefix ");
        assert_eq!(streamed, b"prefix ");

        // Simulate dynamic `oms-auth` token refresh on the same handle.
        let oauth_v2 = "oauth-codex-access-v2-998877665544";
        broker
            .register_secret(secret_entry("codex-oauth", oauth_v2))
            .unwrap();

        // Simulate a long Copilot session JWT (> DEFAULT_MAX_PATTERN_BYTES) registered dynamically.
        let copilot_jwt = format!(
            "tid={};exp=1999999999;sig={}",
            "a".repeat(DEFAULT_MAX_PATTERN_BYTES),
            "b".repeat(DEFAULT_MAX_PATTERN_BYTES)
        );
        assert!(copilot_jwt.len() > DEFAULT_MAX_PATTERN_BYTES);
        broker
            .register_secret(secret_entry("copilot-session", &copilot_jwt))
            .unwrap();

        let combined = format!("v1={oauth_v1} v2={oauth_v2} copilot={copilot_jwt} done");
        assert_eq!(
            prior_clone.redact_bytes(combined.as_bytes()),
            b"v1=[REDACTED] v2=[REDACTED] copilot=[REDACTED] done"
        );

        for chunk in combined.as_bytes().chunks(7) {
            streamed.extend_from_slice(&live_stream.push_chunk(chunk));
        }
        streamed.extend_from_slice(&live_stream.finish());
        assert_eq!(
            streamed,
            b"prefix v1=[REDACTED] v2=[REDACTED] copilot=[REDACTED] done"
        );
    }

    #[test]
    fn short_placeholder_secrets_stay_out_of_shared_streaming_redactor_while_broker_scrubs_them() {
        let shared_redactor = StreamingLiteralRedactor::with_default_limit(Vec::new()).unwrap();
        let prior_clone = shared_redactor.clone();

        let broker = ScopedHttpCredentialBroker::new(LiveEpochFence::initial()).unwrap();
        broker
            .register_secret(secret_entry("pre-short", "localxx"))
            .unwrap();
        let broker = broker.with_redactor(shared_redactor).unwrap();
        broker
            .register_secret(secret_entry("post-short", "ollama"))
            .unwrap();
        broker
            .register_secret(secret_entry("exact-min", "localxxx"))
            .unwrap();

        assert_eq!(
            prior_clone.redact_bytes(b"path src/localxx.rs uses ollama and localxxx"),
            b"path src/localxx.rs uses ollama and [REDACTED]"
        );
        assert!(
            !broker
                .scrub_diagnostic("rejected localxx and ollama")
                .contains("localxx")
        );
        assert!(
            !broker
                .scrub_diagnostic("rejected localxx and ollama")
                .contains("ollama")
        );
    }

    #[test]
    fn register_secret_fails_closed_when_secret_exceeds_attached_redactor_limit() {
        let oversized = "S".repeat(MAX_PROTECTED_SECRET_BYTES.saturating_add(1));

        // 1. Registering an oversized secret when a redactor is attached fails closed without
        //    storing the secret or leaking its bytes.
        let redactor = StreamingLiteralRedactor::with_default_limit(Vec::new()).unwrap();
        let broker = ScopedHttpCredentialBroker::new(LiveEpochFence::initial())
            .unwrap()
            .with_redactor(redactor)
            .unwrap();
        let handle = SecretHandleId::new("oversized-token").unwrap();
        let err = broker
            .register_secret(secret_entry(handle.as_str(), &oversized))
            .unwrap_err();
        assert!(matches!(err, SdkError::InvalidArgument(_)), "{err:?}");
        assert!(!err.to_string().contains(&oversized));
        assert!(
            broker.lookup_secret(&handle).is_none(),
            "failed registration must not store an unprotected secret"
        );

        // 2. Attaching a redactor when an oversized secret was already registered fails closed
        //    without attaching the redactor or partially mutating its rules.
        let broker_pre = ScopedHttpCredentialBroker::new(LiveEpochFence::initial()).unwrap();
        let valid_secret = "sk-valid-preexisting-secret-7777";
        broker_pre
            .register_secret(secret_entry("oversized-pre", &oversized))
            .unwrap();
        broker_pre
            .register_secret(secret_entry("valid-pre", valid_secret))
            .unwrap();
        let late_redactor = StreamingLiteralRedactor::with_default_limit(Vec::new()).unwrap();
        let late_clone = late_redactor.clone();
        let set_err = broker_pre.set_redactor(Some(late_redactor)).unwrap_err();
        assert!(
            matches!(
                set_err,
                RedactorError::PatternTooLong {
                    ref secret_id,
                    len,
                    max_pattern_bytes,
                } if secret_id == "oversized-pre"
                    && len == oversized.len()
                    && max_pattern_bytes == MAX_PROTECTED_SECRET_BYTES
            ),
            "{set_err:?}"
        );
        assert!(!set_err.to_string().contains(&oversized));
        assert!(format!("{broker_pre:?}").contains("has_redactor: false"));
        assert_eq!(
            late_clone.redact_bytes(format!("valid={valid_secret}").as_bytes()),
            format!("valid={valid_secret}").into_bytes(),
            "failed set_redactor must not partially mutate the caller's redactor"
        );
        assert!(
            !broker_pre
                .scrub_diagnostic(&format!("big={oversized}"))
                .contains(&oversized)
        );
        assert!(broker_pre.set_redactor(None).is_ok());

        let with_redactor = StreamingLiteralRedactor::with_default_limit(Vec::new()).unwrap();
        let with_err = broker_pre.with_redactor(with_redactor).unwrap_err();
        assert!(
            matches!(
                with_err,
                RedactorError::PatternTooLong { ref secret_id, .. } if secret_id == "oversized-pre"
            ),
            "{with_err:?}"
        );
    }

    #[tokio::test]
    async fn execute_http_pinned_routes_to_pinned_socket_and_rejects_empty_or_mismatched_addrs() {
        use std::collections::BTreeMap;

        use oms_contracts::{CapabilityEpoch, LeaseEpoch, PolicyEpoch};
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\npinned-ok";
            stream.write_all(resp.as_bytes()).await.unwrap();
            req_text
        });

        let origin = format!("http://pinned-dns-target.invalid:{}", local_addr.port());
        let url = format!("{origin}/v1/search");
        let secret_val = "sk-pinned-broker-secret-12345678";
        let broker = ScopedHttpCredentialBroker::new(LiveEpochFence::initial()).unwrap();
        broker
            .register_secret(
                BrokerSecretEntry::new(
                    SecretHandleId::new("pinned-search-key").unwrap(),
                    secret_val,
                    vec![origin],
                    vec!["/v1".to_owned()],
                )
                .unwrap(),
            )
            .unwrap();

        let make_req = |target_url: String, redirect_policy: RedirectPolicy| HttpBrokerRequest {
            method: "GET".to_owned(),
            url: target_url,
            headers: BTreeMap::new(),
            body: Vec::new(),
            secret_handle: Some(SecretHandleId::new("pinned-search-key").unwrap()),
            credential_header: Some("x-api-key".to_owned()),
            credential_prefix: None,
            credential_scope: None,
            redirect_policy,
            timeout_ms: 5_000,
            lease_epoch: LeaseEpoch::initial(),
            policy_epoch: PolicyEpoch::initial(),
            capability_epoch: CapabilityEpoch::initial(),
        };

        // 1. Empty pinned_addrs fails closed without performing unpinned OS DNS lookup.
        let empty_err = broker
            .execute_http_pinned(make_req(url.clone(), RedirectPolicy::DenyAll), &[])
            .await
            .unwrap_err();
        assert!(
            matches!(empty_err, SdkError::InvalidArgument(_)),
            "{empty_err:?}"
        );

        // 2. Port mismatch fails closed before any network I/O.
        let wrong_port =
            SocketAddr::from(([127, 0, 0, 1], local_addr.port().wrapping_add(1).max(1)));
        let port_err = broker
            .execute_http_pinned(
                make_req(url.clone(), RedirectPolicy::DenyAll),
                &[wrong_port],
            )
            .await
            .unwrap_err();
        assert!(
            matches!(port_err, SdkError::InvalidArgument(_)),
            "{port_err:?}"
        );

        // 3. Unspecified IP fails closed.
        let unspec = SocketAddr::from(([0, 0, 0, 0], local_addr.port()));
        let unspec_err = broker
            .execute_http_pinned(make_req(url.clone(), RedirectPolicy::DenyAll), &[unspec])
            .await
            .unwrap_err();
        assert!(
            matches!(unspec_err, SdkError::InvalidArgument(_)),
            "{unspec_err:?}"
        );

        // 4. IP literal host mismatch fails closed.
        let ip_literal_url = format!("http://127.0.0.1:{}/v1/search", local_addr.port());
        let mismatched_ip = SocketAddr::from(([127, 0, 0, 2], local_addr.port()));
        let ip_err = broker
            .execute_http_pinned(
                make_req(ip_literal_url, RedirectPolicy::DenyAll),
                &[mismatched_ip],
            )
            .await
            .unwrap_err();
        assert!(matches!(ip_err, SdkError::InvalidArgument(_)), "{ip_err:?}");

        // 5. Cross-origin redirect policy fails closed for pinned dispatch.
        let redirect_err = broker
            .execute_http_pinned(
                make_req(
                    url.clone(),
                    RedirectPolicy::AllowListedOrigins {
                        origins: vec!["https://other.example.com".to_owned()],
                    },
                ),
                &[local_addr],
            )
            .await
            .unwrap_err();
        assert!(
            matches!(redirect_err, SdkError::CapabilityDenied(_)),
            "{redirect_err:?}"
        );

        // 6. Valid pinned address connects directly to our local TCP server for an unresolvable
        //    `.invalid` hostname and injects the scoped secret header.
        let reply = broker
            .execute_http_pinned(make_req(url, RedirectPolicy::DenyAll), &[local_addr])
            .await
            .unwrap();
        assert_eq!(reply.status, 200);
        assert_eq!(reply.body, b"pinned-ok");

        let raw_http = server_task.await.unwrap();
        let lower = raw_http.to_ascii_lowercase();
        assert!(
            lower.contains(&format!(
                "host: pinned-dns-target.invalid:{}",
                local_addr.port()
            )),
            "expected pinned Host header, got:\n{raw_http}"
        );
        assert!(
            raw_http.contains(&format!("x-api-key: {secret_val}")),
            "expected injected secret header on pinned request, got:\n{raw_http}"
        );
    }

    fn uncredentialed_pinned_request(addr: SocketAddr, timeout_ms: u64) -> HttpBrokerRequest {
        use std::collections::BTreeMap;

        use oms_contracts::{CapabilityEpoch, LeaseEpoch, PolicyEpoch};

        HttpBrokerRequest {
            method: "GET".to_owned(),
            url: format!("http://pinned-stream.invalid:{}/v1/test", addr.port()),
            headers: BTreeMap::new(),
            body: Vec::new(),
            secret_handle: None,
            credential_header: None,
            credential_prefix: None,
            credential_scope: None,
            redirect_policy: RedirectPolicy::DenyAll,
            timeout_ms,
            lease_epoch: LeaseEpoch::initial(),
            policy_epoch: PolicyEpoch::initial(),
            capability_epoch: CapabilityEpoch::initial(),
        }
    }

    async fn spawn_raw_response(
        pieces: Vec<(Vec<u8>, Duration)>,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                let count = stream.read(&mut buf).await.unwrap_or(0);
                if count == 0 {
                    return;
                }
                request.extend_from_slice(&buf[..count]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            for (bytes, delay) in pieces {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                if stream.write_all(&bytes).await.is_err() {
                    return;
                }
            }
        });
        (addr, task)
    }

    async fn spawn_redirected_response(
        body: Vec<u8>,
    ) -> (SocketAddr, tokio::task::JoinHandle<Vec<String>>) {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::{TcpListener, TcpStream},
        };

        async fn read_request_line(stream: &mut TcpStream) -> String {
            let mut request = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                let count = stream.read(&mut buf).await.unwrap_or(0);
                if count == 0 {
                    break;
                }
                request.extend_from_slice(&buf[..count]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            String::from_utf8_lossy(&request)
                .lines()
                .next()
                .unwrap_or_default()
                .to_owned()
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut first, _) = listener.accept().await.unwrap();
            let first_line = read_request_line(&mut first).await;
            first
                .write_all(
                    b"HTTP/1.1 303 See Other\r\nLocation: /v1/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            drop(first);

            let (mut final_hop, _) = listener.accept().await.unwrap();
            let final_line = read_request_line(&mut final_hop).await;
            let headers = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            final_hop.write_all(headers.as_bytes()).await.unwrap();
            final_hop.write_all(&body).await.unwrap();
            vec![first_line, final_line]
        });
        (addr, task)
    }

    async fn spawn_backpressured_response() -> (SocketAddr, tokio::task::JoinHandle<bool>) {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                let count = socket.read(&mut buf).await.unwrap_or(0);
                if count == 0 {
                    return true;
                }
                request.extend_from_slice(&buf[..count]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            if socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )
                .await
                .is_err()
            {
                return true;
            }

            let payload = vec![b'x'; 64 * 1024];
            for _ in 0..256 {
                if socket.write_all(b"10000\r\n").await.is_err()
                    || socket.write_all(&payload).await.is_err()
                    || socket.write_all(b"\r\n").await.is_err()
                {
                    return true;
                }
            }
            matches!(socket.read(&mut buf).await, Ok(0) | Err(_))
        });
        (addr, task)
    }

    #[tokio::test]
    async fn pinned_stream_enforces_chunked_source_cap_and_accepts_exact_cap() {
        let exact = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\nABCD\r\n4\r\nEFGH\r\n0\r\n\r\n";
        let (exact_addr, exact_server) =
            spawn_raw_response(vec![(exact.to_vec(), Duration::ZERO)]).await;
        let broker = ScopedHttpCredentialBroker::new(LiveEpochFence::initial()).unwrap();
        let exact_stream = broker
            .execute_http_pinned_stream(
                uncredentialed_pinned_request(exact_addr, 2_000),
                &[exact_addr],
                8,
            )
            .await
            .unwrap();
        let exact_response = exact_stream
            .collect_bounded(8, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(exact_response.body, b"ABCDEFGH");
        exact_server.await.unwrap();

        let oversized = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\nABCD\r\n4\r\nEFGH\r\n0\r\n\r\n";
        let (oversized_addr, oversized_server) =
            spawn_raw_response(vec![(oversized.to_vec(), Duration::ZERO)]).await;
        let oversized_stream = broker
            .execute_http_pinned_stream(
                uncredentialed_pinned_request(oversized_addr, 2_000),
                &[oversized_addr],
                7,
            )
            .await
            .unwrap();
        let error = oversized_stream
            .collect_bounded(7, Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            PinnedHttpStreamError::ResponseTooLarge { limit_bytes: 7, .. }
        ));
        oversized_server.await.unwrap();
    }

    #[tokio::test]
    async fn pinned_stream_rejects_declared_oversize_and_underflow() {
        let declared_oversize =
            b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\n123456789";
        let (oversize_addr, oversize_server) =
            spawn_raw_response(vec![(declared_oversize.to_vec(), Duration::ZERO)]).await;
        let broker = ScopedHttpCredentialBroker::new(LiveEpochFence::initial()).unwrap();
        let oversize_stream = broker
            .execute_http_pinned_stream(
                uncredentialed_pinned_request(oversize_addr, 2_000),
                &[oversize_addr],
                8,
            )
            .await
            .unwrap();
        assert!(matches!(
            oversize_stream
                .collect_bounded(8, Duration::from_secs(1))
                .await,
            Err(PinnedHttpStreamError::ResponseTooLarge { limit_bytes: 8, .. })
        ));
        oversize_server.await.unwrap();

        let underflow = b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nabc";
        let (underflow_addr, underflow_server) =
            spawn_raw_response(vec![(underflow.to_vec(), Duration::ZERO)]).await;
        let underflow_stream = broker
            .execute_http_pinned_stream(
                uncredentialed_pinned_request(underflow_addr, 2_000),
                &[underflow_addr],
                16,
            )
            .await
            .unwrap();
        assert!(matches!(
            underflow_stream
                .collect_bounded(16, Duration::from_secs(1))
                .await,
            Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
        ));
        underflow_server.await.unwrap();
    }

    #[tokio::test]
    async fn pinned_stream_propagates_network_failure_after_prefix() {
        let header_and_prefix = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n";
        let truncated_next_chunk = b"5\r\nxy";
        let (addr, server) = spawn_raw_response(vec![
            (header_and_prefix.to_vec(), Duration::ZERO),
            (truncated_next_chunk.to_vec(), Duration::from_millis(25)),
        ])
        .await;
        let broker = ScopedHttpCredentialBroker::new(LiveEpochFence::initial()).unwrap();
        let stream = broker
            .execute_http_pinned_stream(uncredentialed_pinned_request(addr, 2_000), &[addr], 64)
            .await
            .unwrap();
        let (_head, mut body) = stream.into_parts();
        let mut prefix = Vec::new();
        let failure = loop {
            match body.next_chunk().await {
                Ok(Some(chunk)) => prefix.extend_from_slice(&chunk),
                Ok(None) => panic!("truncated source must not signal successful End"),
                Err(error) => break error,
            }
        };
        assert_eq!(prefix, b"abcxy");
        assert!(matches!(
            failure,
            PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_))
        ));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn pinned_stream_uses_final_redirect_method_for_body_framing_and_limits() {
        let body = b"redirect-body".to_vec();
        let (valid_addr, valid_server) = spawn_redirected_response(body.clone()).await;
        let broker = ScopedHttpCredentialBroker::new(LiveEpochFence::initial()).unwrap();
        let mut valid_request = uncredentialed_pinned_request(valid_addr, 2_000);
        valid_request.method = "HEAD".to_owned();
        valid_request.redirect_policy = RedirectPolicy::SameOriginOnly;
        let response = broker
            .execute_http_pinned_stream(valid_request, &[valid_addr], body.len())
            .await
            .unwrap()
            .collect_bounded(body.len(), Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(response.body, body);
        assert_eq!(response.redirect_count, 1);
        assert!(response.final_url.ends_with("/v1/final"));
        let request_lines = valid_server.await.unwrap();
        assert!(request_lines[0].starts_with("HEAD "));
        assert!(request_lines[1].starts_with("GET "));

        let oversized_body = b"too-large".to_vec();
        let (oversized_addr, oversized_server) =
            spawn_redirected_response(oversized_body.clone()).await;
        let mut oversized_request = uncredentialed_pinned_request(oversized_addr, 2_000);
        oversized_request.method = "HEAD".to_owned();
        oversized_request.redirect_policy = RedirectPolicy::SameOriginOnly;
        let error = broker
            .execute_http_pinned_stream(oversized_request, &[oversized_addr], 8)
            .await
            .unwrap()
            .collect_bounded(8, Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            PinnedHttpStreamError::ResponseTooLarge { limit_bytes: 8, .. }
        ));
        let request_lines = oversized_server.await.unwrap();
        assert!(request_lines[0].starts_with("HEAD "));
        assert!(request_lines[1].starts_with("GET "));
    }

    #[tokio::test]
    async fn pinned_stream_treats_lowercase_head_as_body_bearing_wire_method() {
        let response =
            b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nbody-data";
        let (addr, server) = spawn_raw_response(vec![(response.to_vec(), Duration::ZERO)]).await;
        let broker = ScopedHttpCredentialBroker::new(LiveEpochFence::initial()).unwrap();
        let mut request = uncredentialed_pinned_request(addr, 2_000);
        request.method = "head".to_owned();
        let collected = broker
            .execute_http_pinned_stream(request, &[addr], 9)
            .await
            .unwrap()
            .collect_bounded(9, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(collected.body, b"body-data");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn pinned_stream_deadline_closes_upstream_while_consumer_queue_is_full() {
        let (addr, server) = spawn_backpressured_response().await;
        let broker = ScopedHttpCredentialBroker::new(LiveEpochFence::initial()).unwrap();
        let stream = broker
            .execute_http_pinned_stream(
                uncredentialed_pinned_request(addr, 500),
                &[addr],
                32 * 1024 * 1024,
            )
            .await
            .unwrap();

        let socket_closed = tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("absolute deadline must close a backpressured upstream socket")
            .unwrap();
        assert!(socket_closed);
        drop(stream);
    }

    #[tokio::test]
    async fn pinned_stream_consumer_drop_cancels_backpressured_source() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let successful_writes = Arc::new(AtomicUsize::new(0));
        let writes = Arc::clone(&successful_writes);
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                let count = socket.read(&mut buf).await.unwrap_or(0);
                if count == 0 || buf[..count].windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            let payload = vec![b'x'; 8 * 1024];
            for _ in 0..256 {
                if socket.write_all(b"2000\r\n").await.is_err()
                    || socket.write_all(&payload).await.is_err()
                    || socket.write_all(b"\r\n").await.is_err()
                {
                    break;
                }
                writes.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        });

        let broker = ScopedHttpCredentialBroker::new(LiveEpochFence::initial()).unwrap();
        let stream = broker
            .execute_http_pinned_stream(
                uncredentialed_pinned_request(addr, 2_000),
                &[addr],
                4 * 1024 * 1024,
            )
            .await
            .unwrap();
        drop(stream);
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .expect("consumer drop must close upstream promptly")
            .unwrap();
        assert!(
            successful_writes.load(Ordering::SeqCst) < 256,
            "consumer drop must stop the source before it writes the full response"
        );
    }
}
