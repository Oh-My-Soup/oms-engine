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
//!   [`RedirectPolicy`](oms_contracts::RedirectPolicy) enforcement and secret-scope
//!   reauthorization. Credential headers that a caller has set itself are not sent on to another
//!   origin.
//! - An error after a request may have reached the server is `TimedOut` or `ConnectionLost`, never
//!   a definite failure. That includes a response over the size limit.
//! - Diagnostic scrubbing through [`StreamingLiteralRedactor`] and registered secret literals so
//!   credentials never leak in error strings.

use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, PoisonError, RwLock},
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::{HttpBrokerRequest, HttpBrokerResponse, SecretHandleId};
use oms_sdk::{HttpBrokerStreamResponse, HttpCredentialBroker, SdkError};
use reqwest::Response;
use tokio::sync::mpsc;

use self::request::{AuthorizedResponse, lost_response};
use crate::{
    epochs::LiveEpochFence,
    redactor::{ProtectedSecret, StreamingLiteralRedactor, redact_whole},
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
        *self
            .redactor
            .write()
            .unwrap_or_else(PoisonError::into_inner) = redactor;
    }

    /// Register (or replace) a scoped secret entry in the broker registry.
    ///
    /// All `allowed_origins` are validated and normalized to canonical `scheme://host:port` form.
    /// If overwriting an existing handle narrows its origins, paths or bounds, monotonically
    /// bumps `capability_epoch` on [`LiveEpochFence`] so in-flight requests are fenced.
    pub fn register_secret(&self, mut entry: BrokerSecretEntry) -> Result<(), SdkError> {
        entry.normalize()?;
        let narrowed = {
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
        let AuthorizedResponse {
            mut response,
            headers,
            final_url,
            redirect_count,
            ..
        } = self.send_authorized_request(req, false).await?;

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
        } = self.send_authorized_request(req, true).await?;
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

impl ScopedHttpCredentialBroker {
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
}
