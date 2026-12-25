//! Centralized ETag-versioned credential & refresh broker (`AuthBrokerService`, RFC-0001 §3.2, R1).
//!
//! Security boundary (`R1`, RFC-0001 §3.2):
//! - Secret refresh credentials (`refresh_token`, `client_secret`, `dpop_private_key`)
//!   are held strictly inside the daemon process and NEVER leave over IPC.
//! - Every snapshot response passes through [`redact_for_wire`] AND uses the structurally
//!   secret-free [`RedactedCredentialEntry`] DTO so zero secret refresh bytes can ever
//!   appear in serialized wire payloads.
//! - Every refresh error, cooldown reason, and re-auth reason is scrubbed against both stored
//!   secret literals and generic credential patterns before being stored or returned (`CS-55`).

use std::{
    collections::BTreeMap,
    sync::{Arc, LazyLock},
    time::{Duration, Instant},
};

use async_trait::async_trait;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::sync::Mutex;

use crate::{error::DaemonError, server::whole_millis};

/// How far the system clock and the uptime can drift apart before the end of a cooldown is
/// corrected. Without this, small differences would make a new version on every read.
const CLOCK_TOLERANCE_MS: u64 = 1_000;

/// Hard upper bound on credentials stored in-daemon (`CS-37`).
pub const MAX_STORED_CREDENTIALS: usize = 256;

/// Hard upper bound on credential cooldown durations (7 days, preventing overflow bypass).
pub const MAX_COOLDOWN_MS: u64 = 7 * 24 * 60 * 60 * 1_000;

/// Default hard deadline for a single upstream [`CredentialRefresher::refresh`] call (`CS-37`).
pub const DEFAULT_REFRESH_TIMEOUT: Duration = Duration::from_secs(20);

/// Maximum byte length of sanitized cooldown/error reasons stored or returned over IPC (`CS-37`).
const MAX_AUTH_REASON_BYTES: usize = 256;

/// Maximum byte length of a `credential_id` or `provider` identifier (`CS-37`).
const MAX_CREDENTIAL_KEY_BYTES: usize = 128;

/// Minimum length of a stored secret literal scrubbed verbatim from error/cooldown strings.
const MIN_EXACT_LITERAL_SCRUB_LEN: usize = 4;

/// Canonical sensitive field names strictly stripped by [`redact_for_wire`].
const FORBIDDEN_WIRE_KEYS: &[&str] = &[
    "refresh_token",
    "refreshtoken",
    "client_secret",
    "clientsecret",
    "dpop_private_key",
    "dpopprivatekey",
];

static GENERIC_SECRET_PATTERNS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    let patterns = [
        r"(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        r"(?i)\b(?:Bearer|Basic)\s+[A-Za-z0-9\-._~+/=]{6,}",
        r#"(?i)(?:"?(?:refresh_token|refreshtoken|access_token|accesstoken|client_secret|clientsecret|dpop_private_key|dpopprivatekey|api_key|apikey|authorization|password|secret|token)"?\s*[:=]\s*"?)([^\s"',;}{]+)"#,
        r"\b(?:sk-[A-Za-z0-9_\-]{12,}|gh[pousr]_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]{12,}|(?:AKIA|ASIA)[0-9A-Z]{16})\b",
    ];
    patterns
        .into_iter()
        .filter_map(|pat| Regex::new(pat).ok())
        .collect()
});

fn is_forbidden_wire_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    FORBIDDEN_WIRE_KEYS
        .iter()
        .any(|&forbidden| lower == forbidden)
}

/// Recursively scrub `refresh_token`, `client_secret`, and `dpop_private_key` (in `snake_case`
/// or camelCase) from ANY JSON value before wire serialization (`R1`, RFC §3.2).
pub fn redact_for_wire(raw: &Value) -> Value {
    match raw {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => raw.clone(),
        Value::Array(items) => Value::Array(items.iter().map(redact_for_wire).collect()),
        Value::Object(map) => {
            let mut clean = Map::with_capacity(map.len());
            for (key, value) in map {
                if is_forbidden_wire_key(key) {
                    continue;
                }
                clean.insert(key.clone(), redact_for_wire(value));
            }
            Value::Object(clean)
        }
    }
}

fn collect_forbidden_json_strings<'a>(
    value: &'a Value,
    inside_forbidden: bool,
    out: &mut Vec<&'a str>,
) {
    match value {
        Value::String(text) if inside_forbidden && text.len() >= MIN_EXACT_LITERAL_SCRUB_LEN => {
            out.push(text.as_str());
        }
        Value::Array(items) => {
            for item in items {
                collect_forbidden_json_strings(item, inside_forbidden, out);
            }
        }
        Value::Object(map) => {
            for (key, val) in map {
                collect_forbidden_json_strings(
                    val,
                    inside_forbidden || is_forbidden_wire_key(key),
                    out,
                );
            }
        }
        _ => {}
    }
}

fn sanitize_auth_reason(raw: &str, cred: &StoredCredential) -> String {
    let mut scrubbed = raw.to_owned();

    // 1. Scrub exact known secret literals belonging to this credential (longest first).
    let mut literals: Vec<&str> = Vec::new();
    for field in [
        cred.refresh_token.as_deref(),
        cred.client_secret.as_deref(),
        cred.dpop_private_key.as_deref(),
        cred.access_token.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if field.len() >= MIN_EXACT_LITERAL_SCRUB_LEN {
            literals.push(field);
        }
    }
    collect_forbidden_json_strings(&cred.metadata, false, &mut literals);
    literals.sort_by_key(|literal| std::cmp::Reverse(literal.len()));
    for literal in literals {
        if scrubbed.contains(literal) {
            scrubbed = scrubbed.replace(literal, "[REDACTED]");
        }
    }

    // 2. Scrub generic secret/token patterns so upstream error echoes cannot leak secrets.
    for regex in GENERIC_SECRET_PATTERNS.iter() {
        scrubbed = regex.replace_all(&scrubbed, "[REDACTED]").into_owned();
    }

    // 3. Collapse control characters and bound length (CS-37).
    let normalized: String = scrubbed
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    let trimmed = normalized.trim();
    if trimmed.len() <= MAX_AUTH_REASON_BYTES {
        return trimmed.to_owned();
    }
    let cut = trimmed.floor_char_boundary(MAX_AUTH_REASON_BYTES);
    trimmed.get(..cut).unwrap_or_default().to_owned()
}

/// Input payload used to register/update a credential inside the daemon's local credential store.
///
/// Implements a custom redacted [`std::fmt::Debug`] so secret tokens/keys never leak to logs.
#[derive(Clone, Serialize, Deserialize)]
pub struct StoredCredentialInput {
    pub credential_id: String,
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpop_private_key: Option<String>,
    #[serde(default)]
    pub metadata: Value,
}

impl std::fmt::Debug for StoredCredentialInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredCredentialInput")
            .field("credential_id", &self.credential_id)
            .field("provider", &self.provider)
            .field("account_label", &self.account_label)
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "<REDACTED>"),
            )
            .field("expires_at_unix_ms", &self.expires_at_unix_ms)
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<REDACTED>"),
            )
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "<REDACTED>"),
            )
            .field(
                "dpop_private_key",
                &self.dpop_private_key.as_ref().map(|_| "<REDACTED>"),
            )
            .field("metadata", &redact_for_wire(&self.metadata))
            .finish()
    }
}

/// Daemon-internal credential record holding refresh secrets strictly in-process.
///
/// Intentionally does NOT implement `Serialize` so it can NEVER be accidentally serialized
/// onto an IPC wire response, and implements a custom redacted [`std::fmt::Debug`].
#[derive(Clone)]
pub struct StoredCredential {
    pub credential_id: String,
    pub provider: String,
    pub account_label: Option<String>,
    pub access_token: Option<String>,
    pub expires_at_unix_ms: Option<u64>,
    pub refresh_token: Option<String>,
    pub client_secret: Option<String>,
    pub dpop_private_key: Option<String>,
    pub metadata: Value,
    pub blocked_until_unix_ms: Option<u64>,
    pub block_reason: Option<String>,
    pub refresh_count: u64,
}

impl std::fmt::Debug for StoredCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredCredential")
            .field("credential_id", &self.credential_id)
            .field("provider", &self.provider)
            .field("account_label", &self.account_label)
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "<REDACTED>"),
            )
            .field("expires_at_unix_ms", &self.expires_at_unix_ms)
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<REDACTED>"),
            )
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "<REDACTED>"),
            )
            .field(
                "dpop_private_key",
                &self.dpop_private_key.as_ref().map(|_| "<REDACTED>"),
            )
            .field("metadata", &redact_for_wire(&self.metadata))
            .field("blocked_until_unix_ms", &self.blocked_until_unix_ms)
            .field("block_reason", &self.block_reason)
            .field("refresh_count", &self.refresh_count)
            .finish()
    }
}

impl StoredCredential {
    /// Project this daemon-internal record into a strictly wire-redacted [`RedactedCredentialEntry`].
    ///
    /// Guarantees `refresh_token`, `client_secret`, and `dpop_private_key` are NEVER present
    /// in the returned entry or its `metadata` JSON.
    fn to_redacted_entry(&self, now_unix_ms: u64) -> RedactedCredentialEntry {
        let is_blocked = self.blocked_until_unix_ms.is_some_and(|until| {
            now_unix_ms < until || (until == u64::MAX && now_unix_ms == u64::MAX)
        });
        let has_refresh_credential = self.refresh_token.is_some()
            || self.client_secret.is_some()
            || self.dpop_private_key.is_some();

        RedactedCredentialEntry {
            credential_id: self.credential_id.clone(),
            provider: self.provider.clone(),
            account_label: self.account_label.clone(),
            access_token: self.access_token.clone(),
            expires_at_unix_ms: self.expires_at_unix_ms,
            has_refresh_credential,
            is_blocked,
            blocked_until_unix_ms: if is_blocked {
                self.blocked_until_unix_ms
            } else {
                None
            },
            block_reason: if is_blocked {
                self.block_reason.clone()
            } else {
                None
            },
            refresh_count: self.refresh_count,
            metadata: redact_for_wire(&self.metadata),
        }
    }
}

/// Strictly redacted credential snapshot entry transmitted over IPC.
///
/// Structurally omits `refresh_token`, `client_secret`, and `dpop_private_key`. Its
/// [`std::fmt::Debug`] output also hides the access token.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct RedactedCredentialEntry {
    pub credential_id: String,
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_ms: Option<u64>,
    pub has_refresh_credential: bool,
    pub is_blocked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_until_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_reason: Option<String>,
    pub refresh_count: u64,
    #[serde(default)]
    pub metadata: Value,
}

impl std::fmt::Debug for RedactedCredentialEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedactedCredentialEntry")
            .field("credential_id", &self.credential_id)
            .field("provider", &self.provider)
            .field("account_label", &self.account_label)
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "<REDACTED>"),
            )
            .field("expires_at_unix_ms", &self.expires_at_unix_ms)
            .field("has_refresh_credential", &self.has_refresh_credential)
            .field("is_blocked", &self.is_blocked)
            .field("blocked_until_unix_ms", &self.blocked_until_unix_ms)
            .field("block_reason", &self.block_reason)
            .field("refresh_count", &self.refresh_count)
            .field("metadata", &redact_for_wire(&self.metadata))
            .finish()
    }
}

/// Versioned snapshot of all brokered credentials returned over IPC.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RedactedAuthSnapshot {
    pub etag: u64,
    pub server_now_ms: u64,
    pub credentials: Vec<RedactedCredentialEntry>,
}

/// ETag-conditional snapshot response (`NotModified` when client `ETag` matches current broker `ETag`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AuthSnapshotResponse {
    NotModified { etag: u64 },
    Snapshot(RedactedAuthSnapshot),
}

/// Result produced server-side by a [`CredentialRefresher`] inside the daemon.
#[derive(Clone)]
pub struct RefreshedTokenResult {
    pub new_access_token: String,
    pub new_expires_at_unix_ms: Option<u64>,
    /// Optional rotated refresh token retained strictly inside the daemon.
    pub rotated_refresh_token: Option<String>,
}

impl std::fmt::Debug for RefreshedTokenResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RefreshedTokenResult")
            .field("new_access_token", &"<REDACTED>")
            .field("new_expires_at_unix_ms", &self.new_expires_at_unix_ms)
            .field(
                "rotated_refresh_token",
                &self.rotated_refresh_token.as_ref().map(|_| "<REDACTED>"),
            )
            .finish()
    }
}

/// Input passed to [`CredentialRefresher::refresh`] strictly inside `oms-daemon`.
///
/// Implements a custom redacted [`std::fmt::Debug`] so secret refresh tokens/keys never leak.
#[derive(Clone)]
pub struct RefreshRequest {
    pub credential: StoredCredential,
    pub now_unix_ms: u64,
}

impl std::fmt::Debug for RefreshRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RefreshRequest")
            .field("credential", &self.credential)
            .field("now_unix_ms", &self.now_unix_ms)
            .finish()
    }
}

/// Outcome returned by [`CredentialRefresher::refresh`] inside `oms-daemon`.
#[derive(Clone)]
pub enum RefreshOutcome {
    /// Server-side OAuth/DPoP refresh succeeded with a new access token (and optional rotated
    /// refresh token stored strictly inside the daemon).
    Refreshed(RefreshedTokenResult),
    /// Upstream identity provider returned a transient rate-limit/cooldown; place account on
    /// cooldown for `retry_after_ms` and surface [`DaemonError::RefreshFailed`].
    Cooldown { retry_after_ms: u64, reason: String },
    /// Refresh material was revoked or expired permanently; caller must sign in again.
    ReauthRequired { reason: String },
}

impl std::fmt::Debug for RefreshOutcome {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refreshed(tokens) => formatter.debug_tuple("Refreshed").field(tokens).finish(),
            Self::Cooldown { retry_after_ms, .. } => formatter
                .debug_struct("Cooldown")
                .field("retry_after_ms", retry_after_ms)
                .field("reason", &"<REDACTED>")
                .finish(),
            Self::ReauthRequired { .. } => formatter
                .debug_struct("ReauthRequired")
                .field("reason", &"<REDACTED>")
                .finish(),
        }
    }
}

/// Pluggable server-side OAuth/DPoP credential refresher executed exclusively inside `oms-daemon`.
#[async_trait]
pub trait CredentialRefresher: Send + Sync {
    async fn refresh(&self, req: RefreshRequest) -> Result<RefreshOutcome, DaemonError>;
}

/// Routes credential refreshes to provider-specific [`CredentialRefresher`] implementations,
/// falling back to a default refresher (defaulting to [`UnavailableRefresher`]).
pub struct ProviderRefresherRouter {
    providers: BTreeMap<String, Arc<dyn CredentialRefresher>>,
    fallback: Arc<dyn CredentialRefresher>,
}

impl Default for ProviderRefresherRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl ProviderRefresherRouter {
    /// Create a router whose fallback refuses unconfigured providers fail-closed.
    pub fn new() -> Self {
        Self {
            providers: BTreeMap::new(),
            fallback: Arc::new(UnavailableRefresher),
        }
    }

    /// Override the fallback refresher used when no provider-specific handler is registered.
    pub fn with_fallback(mut self, fallback: Arc<dyn CredentialRefresher>) -> Self {
        self.fallback = fallback;
        self
    }

    /// Register a [`CredentialRefresher`] for `provider` (matched case-insensitively).
    pub fn register_provider(
        mut self,
        provider: impl Into<String>,
        refresher: Arc<dyn CredentialRefresher>,
    ) -> Self {
        self.providers
            .insert(provider.into().trim().to_ascii_lowercase(), refresher);
        self
    }
}

#[async_trait]
impl CredentialRefresher for ProviderRefresherRouter {
    async fn refresh(&self, req: RefreshRequest) -> Result<RefreshOutcome, DaemonError> {
        let key = req.credential.provider.trim().to_ascii_lowercase();
        let target = self
            .providers
            .get(&key)
            .map_or(&self.fallback, |configured| configured);
        target.refresh(req).await
    }
}

/// Deterministic in-process refresher for tests. It asks no identity provider, so the access tokens
/// that it returns are made up.
pub struct DefaultInProcessRefresher;

#[async_trait]
impl CredentialRefresher for DefaultInProcessRefresher {
    async fn refresh(&self, req: RefreshRequest) -> Result<RefreshOutcome, DaemonError> {
        let cred = &req.credential;
        if cred.refresh_token.is_none()
            && cred.client_secret.is_none()
            && cred.dpop_private_key.is_none()
        {
            return Err(DaemonError::RefreshFailed(format!(
                "credential `{}` has no server-side refresh material",
                cred.credential_id
            )));
        }
        let next_gen = cred.refresh_count.saturating_add(1);
        Ok(RefreshOutcome::Refreshed(RefreshedTokenResult {
            new_access_token: format!("acc_{}_rev{}", cred.credential_id, next_gen),
            new_expires_at_unix_ms: Some(req.now_unix_ms.saturating_add(3_600_000)),
            rotated_refresh_token: None,
        }))
    }
}

/// Refuses every refresh. For a daemon without a connection to an identity provider, so that a
/// request to refresh a credential leaves its access token as it is.
pub struct UnavailableRefresher;

#[async_trait]
impl CredentialRefresher for UnavailableRefresher {
    async fn refresh(&self, req: RefreshRequest) -> Result<RefreshOutcome, DaemonError> {
        Err(DaemonError::RefreshFailed(format!(
            "this daemon cannot refresh credential `{}`; sign in again",
            req.credential.credential_id
        )))
    }
}

struct BrokerInner {
    etag: u64,
    credentials: BTreeMap<String, StoredCredential>,
    /// Monotonic per-credential mutation counter bumped on every `upsert_credential` so an
    /// in-flight refresh on a replaced/revoked credential cannot overwrite or cool down the new
    /// credential on lock re-entry.
    generations: BTreeMap<String, u64>,
    /// The latest cooldown of each credential. It counts only while the credential is blocked.
    cooldowns: BTreeMap<String, Cooldown>,
}

struct Cooldown {
    started: Instant,
    length_ms: u64,
}

impl BrokerInner {
    /// Correct the end of each cooldown that a system clock which was set back would extend, and
    /// raise `etag` if there is one.
    ///
    /// The uptime of the daemon tells how much of a cooldown can be left. It can stand still while
    /// the computer sleeps, so the system clock can still end a cooldown earlier.
    fn limit_cooldowns(&mut self, now_unix_ms: u64) {
        let Ok(raised_etag) = next_etag(self.etag) else {
            return;
        };
        for (credential_id, cooldown) in &self.cooldowns {
            let Some(blocked_until) = self
                .credentials
                .get_mut(credential_id)
                .and_then(|credential| credential.blocked_until_unix_ms.as_mut())
            else {
                continue;
            };
            let left_ms = cooldown
                .length_ms
                .saturating_sub(whole_millis(cooldown.started.elapsed()));
            let latest_end = now_unix_ms.saturating_add(left_ms);
            if blocked_until.saturating_sub(latest_end) > CLOCK_TOLERANCE_MS {
                *blocked_until = latest_end;
                self.etag = raised_etag;
            }
        }
    }
}

/// The `ETag` after `etag`. Two versions must never share one, or a client keeps the old snapshot.
fn next_etag(etag: u64) -> Result<u64, DaemonError> {
    etag.checked_add(1)
        .ok_or_else(|| DaemonError::Internal("credential versions are used up".to_owned()))
}

/// Centralized ETag-versioned auth broker hosting secret refresh material exclusively server-side.
pub struct AuthBrokerService {
    inner: Mutex<BrokerInner>,
    /// Per-credential single-flight locks so network refreshes never stall unrelated auth RPCs.
    refresh_locks: Mutex<BTreeMap<String, Arc<Mutex<()>>>>,
    refresher: Arc<dyn CredentialRefresher>,
    refresh_timeout: Duration,
}

impl Default for AuthBrokerService {
    fn default() -> Self {
        Self::new(Arc::new(DefaultInProcessRefresher))
    }
}

impl AuthBrokerService {
    pub fn new(refresher: Arc<dyn CredentialRefresher>) -> Self {
        Self {
            inner: Mutex::new(BrokerInner {
                etag: 1,
                credentials: BTreeMap::new(),
                generations: BTreeMap::new(),
                cooldowns: BTreeMap::new(),
            }),
            refresh_locks: Mutex::new(BTreeMap::new()),
            refresher,
            refresh_timeout: DEFAULT_REFRESH_TIMEOUT,
        }
    }

    /// Override the maximum time a single [`CredentialRefresher::refresh`] network call may take.
    pub const fn with_refresh_timeout(mut self, timeout: Duration) -> Self {
        self.refresh_timeout = timeout;
        self
    }

    /// Insert or replace a credential in the daemon's internal store, incrementing `etag`.
    pub async fn upsert_credential(
        &self,
        input: StoredCredentialInput,
    ) -> Result<u64, DaemonError> {
        if input.credential_id.is_empty()
            || input.provider.is_empty()
            || input.credential_id.len() > MAX_CREDENTIAL_KEY_BYTES
            || input.provider.len() > MAX_CREDENTIAL_KEY_BYTES
        {
            return Err(DaemonError::InvalidArgument(format!(
                "credential_id and provider must be 1..={MAX_CREDENTIAL_KEY_BYTES} bytes"
            )));
        }

        let mut guard = self.inner.lock().await;
        if !guard.credentials.contains_key(&input.credential_id)
            && guard.credentials.len() >= MAX_STORED_CREDENTIALS
        {
            return Err(DaemonError::InvalidArgument(format!(
                "stored credential limit ({MAX_STORED_CREDENTIALS}) reached"
            )));
        }
        let etag = next_etag(guard.etag)?;
        let next_generation = guard
            .generations
            .get(&input.credential_id)
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| {
                DaemonError::Internal(format!(
                    "credential `{}` generation counter exhausted",
                    input.credential_id
                ))
            })?;
        let existing_refresh_count = guard
            .credentials
            .get(&input.credential_id)
            .map_or(0, |credential| credential.refresh_count);

        let cred_id = input.credential_id.clone();
        guard.credentials.insert(
            cred_id.clone(),
            StoredCredential {
                credential_id: input.credential_id,
                provider: input.provider,
                account_label: input.account_label,
                access_token: input.access_token,
                expires_at_unix_ms: input.expires_at_unix_ms,
                refresh_token: input.refresh_token,
                client_secret: input.client_secret,
                dpop_private_key: input.dpop_private_key,
                metadata: input.metadata,
                blocked_until_unix_ms: None,
                block_reason: None,
                refresh_count: existing_refresh_count,
            },
        );
        guard.generations.insert(cred_id.clone(), next_generation);
        guard.cooldowns.remove(&cred_id);
        guard.etag = etag;
        Ok(etag)
    }

    /// Return an ETag-conditional, strictly wire-redacted snapshot of all credentials.
    ///
    /// Guarantees ZERO `refresh_token`, `client_secret`, or `dpop_private_key` data leaves
    /// the daemon (`R1`, RFC §3.2).
    pub async fn snapshot(
        &self,
        if_none_match_etag: Option<u64>,
        now_unix_ms: u64,
    ) -> AuthSnapshotResponse {
        let mut guard = self.inner.lock().await;
        guard.limit_cooldowns(now_unix_ms);
        if if_none_match_etag == Some(guard.etag) {
            return AuthSnapshotResponse::NotModified { etag: guard.etag };
        }
        let credentials = guard
            .credentials
            .values()
            .map(|credential| credential.to_redacted_entry(now_unix_ms))
            .collect();
        AuthSnapshotResponse::Snapshot(RedactedAuthSnapshot {
            etag: guard.etag,
            server_now_ms: now_unix_ms,
            credentials,
        })
    }

    /// Place an account/credential on cooldown block across all engine clients, bumping `etag`.
    pub async fn block_account(
        &self,
        credential_id: &str,
        cooldown_ms: u64,
        reason: impl Into<String>,
        now_unix_ms: u64,
    ) -> Result<u64, DaemonError> {
        let blocked_until = now_unix_ms.checked_add(cooldown_ms).ok_or_else(|| {
            DaemonError::InvalidArgument(format!("cooldown_ms {cooldown_ms} is too large"))
        })?;
        let raw_reason = reason.into();
        let mut guard = self.inner.lock().await;
        let etag = next_etag(guard.etag)?;
        let cred = guard
            .credentials
            .get_mut(credential_id)
            .ok_or_else(|| DaemonError::CredentialNotFound(credential_id.to_owned()))?;
        let clean_reason = sanitize_auth_reason(&raw_reason, cred);
        cred.blocked_until_unix_ms = Some(blocked_until);
        cred.block_reason = Some(clean_reason);
        guard.cooldowns.insert(
            credential_id.to_owned(),
            Cooldown {
                started: Instant::now(),
                length_ms: cooldown_ms,
            },
        );
        guard.etag = etag;
        Ok(etag)
    }

    async fn per_credential_lock(&self, credential_id: &str) -> Arc<Mutex<()>> {
        let mut locks = self.refresh_locks.lock().await;
        Arc::clone(
            locks
                .entry(credential_id.to_owned())
                .or_insert_with(|| Arc::new(Mutex::new(()))),
        )
    }

    /// Perform a server-side credential refresh inside the daemon using the stored secret
    /// refresh material, returning ONLY the strictly redacted [`RedactedCredentialEntry`].
    ///
    /// Uses a per-credential single-flight lock and releases the global broker mutex during the
    /// bounded network refresh `.await` so unrelated auth RPCs are never stalled.
    pub async fn request_refresh(
        &self,
        credential_id: &str,
        now_unix_ms: u64,
    ) -> Result<RedactedCredentialEntry, DaemonError> {
        // Verify credential exists before allocating a per-credential lock entry (CS-37).
        {
            let guard = self.inner.lock().await;
            if !guard.credentials.contains_key(credential_id) {
                return Err(DaemonError::CredentialNotFound(credential_id.to_owned()));
            }
        }

        let flight_lock = self.per_credential_lock(credential_id).await;
        let _flight_guard = flight_lock.lock().await;

        // Snapshot credential and its generation counter under a brief lock, then drop
        // `self.inner` before awaiting I/O.
        let (cred_snapshot, expected_generation) = {
            let guard = self.inner.lock().await;
            let _check_etag = next_etag(guard.etag)?;
            let cred = guard
                .credentials
                .get(credential_id)
                .cloned()
                .ok_or_else(|| DaemonError::CredentialNotFound(credential_id.to_owned()))?;
            let generation = guard.generations.get(credential_id).copied().unwrap_or(0);
            (cred, generation)
        };

        let refresh_result = tokio::time::timeout(
            self.refresh_timeout,
            self.refresher.refresh(RefreshRequest {
                credential: cred_snapshot.clone(),
                now_unix_ms,
            }),
        )
        .await;

        let outcome = match refresh_result {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(error)) => {
                let sanitized = sanitize_auth_reason(&error.to_string(), &cred_snapshot);
                return Err(DaemonError::RefreshFailed(sanitized));
            }
            Err(_elapsed) => {
                return Err(DaemonError::RefreshFailed(format!(
                    "credential `{credential_id}` refresh timed out after {}ms",
                    self.refresh_timeout.as_millis()
                )));
            }
        };

        // Re-acquire global lock briefly and verify the credential generation did not advance
        // while the refresh was in flight so a stale/revoked refresh can NEVER overwrite or
        // cool down a newly upserted credential.
        let mut guard = self.inner.lock().await;
        if guard.generations.get(credential_id).copied() != Some(expected_generation) {
            return Err(DaemonError::RefreshFailed(format!(
                "credential `{credential_id}` was modified concurrently during refresh"
            )));
        }
        let etag = next_etag(guard.etag)?;

        let refreshed = match outcome {
            RefreshOutcome::Refreshed(tokens) => tokens,
            RefreshOutcome::Cooldown {
                retry_after_ms,
                reason,
            } => {
                let clean_reason = sanitize_auth_reason(&reason, &cred_snapshot);
                let effective_retry_ms = retry_after_ms.clamp(1, MAX_COOLDOWN_MS);
                let blocked_until = now_unix_ms.saturating_add(effective_retry_ms);
                if let Some(cred) = guard.credentials.get_mut(credential_id) {
                    cred.blocked_until_unix_ms = Some(blocked_until);
                    cred.block_reason = Some(clean_reason.clone());
                }
                guard.cooldowns.insert(
                    credential_id.to_owned(),
                    Cooldown {
                        started: Instant::now(),
                        length_ms: effective_retry_ms,
                    },
                );
                guard.etag = etag;
                return Err(DaemonError::RefreshFailed(format!(
                    "credential `{credential_id}` refresh rate-limited for {effective_retry_ms}ms: {clean_reason}"
                )));
            }
            RefreshOutcome::ReauthRequired { reason } => {
                let clean_reason = sanitize_auth_reason(&reason, &cred_snapshot);
                return Err(DaemonError::RefreshFailed(format!(
                    "credential `{credential_id}` requires re-authentication: {clean_reason}"
                )));
            }
        };

        let cred = guard
            .credentials
            .get_mut(credential_id)
            .ok_or_else(|| DaemonError::CredentialNotFound(credential_id.to_owned()))?;
        cred.access_token = Some(refreshed.new_access_token);
        cred.expires_at_unix_ms = refreshed.new_expires_at_unix_ms;
        if let Some(new_rt) = refreshed.rotated_refresh_token {
            cred.refresh_token = Some(new_rt);
        }
        cred.refresh_count = cred.refresh_count.saturating_add(1);
        cred.blocked_until_unix_ms = None;
        cred.block_reason = None;
        let redacted = cred.to_redacted_entry(now_unix_ms);
        guard.etag = etag;
        Ok(redacted)
    }
}
