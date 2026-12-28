//! Sends a brokered request hop by hop, and checks each hop directly before it leaves.

use std::{collections::BTreeMap, mem, time::Duration};

use oms_contracts::{HttpBrokerRequest, RedirectPolicy, SecretHandleId};
use oms_sdk::SdkError;
use reqwest::{
    Method, Response,
    header::{self, HeaderMap, HeaderName, HeaderValue},
};
use url::Url;

use super::{
    DEFAULT_CREDENTIAL_HEADER, DEFAULT_TIMEOUT_MS, ScopedHttpCredentialBroker,
    origins::{canonical_origin, parse_canonical_origin},
};

/// The response of the last hop. Its body has not been read yet.
pub(super) struct AuthorizedResponse {
    pub(super) response: Response,
    pub(super) headers: BTreeMap<String, String>,
    pub(super) final_url: String,
    pub(super) final_method: Method,
    pub(super) redirect_count: u8,
    pub(super) timeout: Duration,
}

impl ScopedHttpCredentialBroker {
    /// Execute epoch fencing, secret-scope authorization, anti-smuggling checks, and explicit
    /// redirect reauthorization, returning the live response positioned at the body.
    ///
    /// When `streaming` is `true`, the timeout bounds connection/response-header wait (and each
    /// subsequent chunk read) rather than cutting off long streaming generations mid-flight.
    pub(super) async fn send_authorized_request_with_client(
        &self,
        client: &reqwest::Client,
        mut req: HttpBrokerRequest,
        streaming: bool,
    ) -> Result<AuthorizedResponse, SdkError> {
        // Validate live epoch fence BEFORE any URL parsing or network I/O (R13, B3).
        self.validate_epochs(&req)?;

        let body = mem::take(&mut req.body);
        let method = parse_method(&req.method)?;
        let url = Url::parse(&req.url).map_err(|err| {
            SdkError::InvalidArgument(
                self.scrub_diagnostic(&format!("invalid HTTP request URL: {err}")),
            )
        })?;
        let origin = canonical_origin(&url)?;
        let slot = CredentialSlot::of_request(&req)?;
        let headers =
            validate_caller_headers(&req.headers, slot.as_ref().map(|slot| &slot.header))?;
        let timeout = Duration::from_millis(match req.timeout_ms {
            0 => DEFAULT_TIMEOUT_MS,
            timeout_ms => timeout_ms,
        });

        let mut hop = Hop {
            url,
            origin,
            method,
            headers,
            body,
        };
        let mut redirect_count: u8 = 0;
        loop {
            let credential = match &slot {
                Some(slot) => Some(self.authorize_hop(slot, &hop, &req)?),
                None => None,
            };
            self.validate_epochs(&req)?;

            let mut builder = client.request(hop.method.clone(), hop.url.clone());
            if !streaming {
                builder = builder.timeout(timeout);
            }
            for (name, value) in &hop.headers {
                builder = builder.header(name, value);
            }
            if let Some((name, value)) = credential {
                builder = builder.header(name, value);
            }
            // Only a redirect needs the body again.
            let body = if req.redirect_policy == RedirectPolicy::DenyAll {
                mem::take(&mut hop.body)
            } else {
                hop.body.clone()
            };
            if !body.is_empty() {
                builder = builder.body(body);
            }

            let sent = if streaming {
                tokio::time::timeout(timeout, builder.send())
                    .await
                    .map_err(|_| {
                        SdkError::TimedOut(self.scrub_diagnostic(&format!(
                            "HTTP broker timed out awaiting response headers from {}",
                            hop.url.origin().ascii_serialization()
                        )))
                    })?
            } else {
                builder.send().await
            };
            let response = sent.map_err(|err| {
                let message = self.scrub_diagnostic(&format!(
                    "HTTP broker transport error for {}: {err}",
                    hop.url.origin().ascii_serialization()
                ));
                // After a redirect, the server has already handled the first request.
                if redirect_count == 0 && (err.is_connect() || err.is_builder()) {
                    SdkError::Internal(message)
                } else {
                    lost_response(&err, message)
                }
            })?;

            let status = response.status().as_u16();
            if !matches!(status, 301 | 302 | 303 | 307 | 308) {
                return Ok(AuthorizedResponse {
                    headers: joined_headers(response.headers()),
                    response,
                    final_url: hop.url.to_string(),
                    final_method: hop.method,
                    redirect_count,
                    timeout,
                });
            }
            let (url, origin) =
                self.redirect_target(&response, &hop, &req.redirect_policy, redirect_count)?;
            hop.follow_redirect(status, url, origin);
            redirect_count = redirect_count.saturating_add(1);
        }
    }

    pub(super) fn validate_epochs(&self, req: &HttpBrokerRequest) -> Result<(), SdkError> {
        self.epochs
            .validate(req.lease_epoch, req.policy_epoch, req.capability_epoch)
    }

    /// The header with the secret, if the secret may be used for this hop. The secret is looked up
    /// each time, so that a revocation or a narrower scope takes effect at once.
    fn authorize_hop(
        &self,
        slot: &CredentialSlot,
        hop: &Hop,
        req: &HttpBrokerRequest,
    ) -> Result<(HeaderName, HeaderValue), SdkError> {
        let entry = self.lookup_secret(&slot.handle).ok_or_else(|| {
            SdkError::CapabilityDenied(format!(
                "unknown or revoked secret handle '{}'",
                slot.handle
            ))
        })?;
        entry.authorize_hop(
            &hop.url,
            &hop.origin,
            &hop.method,
            req.credential_scope.as_ref(),
            &req.redirect_policy,
        )?;
        let mut value = HeaderValue::from_str(&format!("{}{}", slot.prefix, entry.secret_value))
            .map_err(|_| {
                SdkError::InvalidArgument(
                    "injected credential header value contains invalid HTTP header bytes"
                        .to_owned(),
                )
            })?;
        // Keeps it out of debug output and of the compression table of HTTP/2.
        value.set_sensitive(true);
        Ok((slot.header.clone(), value))
    }

    /// URL and origin that `response` redirects to, if the policy of the request allows it.
    fn redirect_target(
        &self,
        response: &Response,
        hop: &Hop,
        policy: &RedirectPolicy,
        redirect_count: u8,
    ) -> Result<(Url, String), SdkError> {
        if *policy == RedirectPolicy::DenyAll {
            return Err(SdkError::CapabilityDenied(
                "HTTP redirect denied by RedirectPolicy::DenyAll".to_owned(),
            ));
        }
        if redirect_count >= self.max_redirects {
            return Err(SdkError::CapabilityDenied(format!(
                "HTTP redirect limit ({}) exceeded",
                self.max_redirects
            )));
        }
        let location = response
            .headers()
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .filter(|location| !location.is_empty())
            .ok_or_else(|| {
                SdkError::CapabilityDenied("HTTP redirect missing valid Location header".to_owned())
            })?;
        let url = hop.url.join(location).map_err(|err| {
            SdkError::CapabilityDenied(self.scrub_diagnostic(&format!(
                "HTTP redirect Location URL could not be resolved: {err}"
            )))
        })?;
        let origin = canonical_origin(&url)?;

        let refusal = match policy {
            RedirectPolicy::AllowListedOrigins { origins } => {
                let is_listed = origins.iter().any(|allowed| {
                    parse_canonical_origin(allowed).is_ok_and(|canonical| canonical == origin)
                });
                (!is_listed).then(|| {
                    format!(
                        "redirect to unauthorized origin '{origin}' denied by RedirectPolicy::AllowListedOrigins"
                    )
                })
            }
            RedirectPolicy::SameOriginOnly | RedirectPolicy::DenyAll => (origin != hop.origin)
                .then(|| {
                    format!(
                        "cross-origin redirect denied: '{}' -> '{origin}'",
                        hop.origin
                    )
                }),
        };
        match refusal {
            Some(reason) => Err(SdkError::CapabilityDenied(reason)),
            None => Ok((url, origin)),
        }
    }
}

/// Where the secret of a request goes.
struct CredentialSlot {
    handle: SecretHandleId,
    header: HeaderName,
    prefix: String,
}

impl CredentialSlot {
    /// `None` for a request without a secret. Refuses headers that would change the meaning of the
    /// request or of the connection.
    fn of_request(req: &HttpBrokerRequest) -> Result<Option<Self>, SdkError> {
        let Some(handle) = &req.secret_handle else {
            return Ok(None);
        };
        let raw_name = req
            .credential_header
            .as_deref()
            .unwrap_or(DEFAULT_CREDENTIAL_HEADER);
        if raw_name.is_empty() {
            return Err(SdkError::InvalidArgument(
                "credential_header must not be empty when secret_handle is set".to_owned(),
            ));
        }
        let header = HeaderName::from_bytes(raw_name.as_bytes()).map_err(|err| {
            SdkError::InvalidArgument(format!("invalid credential_header '{raw_name}': {err}"))
        })?;
        if matches!(
            header,
            header::HOST
                | header::COOKIE
                | header::CONTENT_LENGTH
                | header::TRANSFER_ENCODING
                | header::CONNECTION
                | header::UPGRADE
                | header::TE
        ) {
            return Err(SdkError::CapabilityDenied(format!(
                "forbidden credential_header '{header}' rejected by HTTP broker"
            )));
        }
        Ok(Some(Self {
            handle: handle.clone(),
            header,
            prefix: req.credential_prefix.clone().unwrap_or_default(),
        }))
    }
}

/// One request to one server, without the secret.
struct Hop {
    url: Url,
    /// Canonical origin of `url`.
    origin: String,
    method: Method,
    headers: Vec<(HeaderName, HeaderValue)>,
    body: Vec<u8>,
}

impl Hop {
    /// Turn this into the request that a redirect with `status` asks for.
    fn follow_redirect(&mut self, status: u16, url: Url, origin: String) {
        let becomes_get =
            status == 303 || (matches!(status, 301 | 302) && self.method == Method::POST);
        if becomes_get {
            self.method = Method::GET;
            self.body.clear();
            self.headers
                .retain(|(name, _)| *name != header::CONTENT_TYPE);
        }
        // A credential that the caller has set itself was meant for the first server only.
        if origin != self.origin {
            self.headers.retain(|(name, _)| {
                !is_credential_header(name)
                    && !matches!(
                        name.as_str(),
                        "api-key" | "x-goog-api-key" | "x-amz-security-token"
                    )
            });
        }
        self.url = url;
        self.origin = origin;
    }
}

fn parse_method(raw: &str) -> Result<Method, SdkError> {
    if raw.is_empty() {
        return Err(SdkError::InvalidArgument(
            "HTTP method must not be empty".to_owned(),
        ));
    }
    Method::from_bytes(raw.as_bytes())
        .map_err(|err| SdkError::InvalidArgument(format!("invalid HTTP method '{raw}': {err}")))
}

/// Headers that a caller cannot set beside a secret of the broker.
fn is_credential_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "authorization" | "proxy-authorization" | "x-api-key" | "cookie"
    )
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

        if injected_cred_header
            .is_some_and(|injected| header_name == *injected || is_credential_header(&header_name))
        {
            return Err(SdkError::CapabilityDenied(format!(
                "caller-supplied credential header '{lower}' is forbidden when secret_handle is used"
            )));
        }

        let header_value = HeaderValue::from_str(raw_value).map_err(|err| {
            SdkError::InvalidArgument(format!("invalid HTTP header value for '{lower}': {err}"))
        })?;
        validated.push((header_name, header_value));
    }

    Ok(validated)
}

/// Response headers as text. Values of a header that occurs more than once are joined with commas.
fn joined_headers(headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut joined: BTreeMap<String, String> = BTreeMap::new();
    for (name, value) in headers {
        let value = String::from_utf8_lossy(value.as_bytes());
        joined
            .entry(name.as_str().to_owned())
            .and_modify(|existing| {
                existing.push_str(", ");
                existing.push_str(&value);
            })
            .or_insert_with(|| value.into_owned());
    }
    joined
}

/// Error of a request that the server may have received and carried out (RFC-0001 §2.2 rule 3).
pub(super) fn lost_response(error: &reqwest::Error, message: String) -> SdkError {
    if error.is_timeout() {
        SdkError::TimedOut(message)
    } else {
        SdkError::connection_lost(message)
    }
}
