//! OMS v2 Runtime Security Brokers, Live Epoch Fence, and Bounded-Literal Streaming Redactor
//! (RFC-0001 §§3.2, 4.3, 7 Phases 1B/1C/1D, R7, R13, R19, B3, B5, Scenarios 7, 10, 15).
//!
//! All modules forbid `unsafe` code and enforce fail-closed security boundaries:
//! - [`redactor`]: Bounded-literal streaming secret redactor guaranteeing Prefix Safety,
//!   Bounded-Delay Progress, and exact byte-for-byte EOF Equivalence with [`redact_whole`].
//! - [`epochs`]: Shared monotonic [`LiveEpochFence`] fencing stale writers at broker pre-I/O.
//! - [`http_broker`]: [`ScopedHttpCredentialBroker`] injecting credentials at the transport
//!   boundary with explicit per-hop [`oms_contracts::RedirectPolicy`] reauthorization.
//! - [`credential_bounds`]: provider instance, account, methods, redirects and expiry that a
//!   credential is bound to.
//! - [`fs_broker`]: [`ConfinedFsCapBroker`] enforcing dispatch-time epoch + handle revalidation
//!   over [`oms_platform_fs_safe::ConfinedRoot`], which stays below its directory and follows no
//!   links.

#![forbid(unsafe_code)]
#![warn(clippy::arithmetic_side_effects)]

pub mod account_tag;
pub mod credential_bounds;
pub mod epochs;
pub mod fs_broker;
pub mod generic_redactor;
pub mod http_broker;
pub mod project_scope;
pub mod redactor;

pub use account_tag::account_tag;
pub use credential_bounds::CredentialBounds;
pub use epochs::{LiveEpochFence, LiveEpochs};
pub use fs_broker::{
    BrokeredRoot, ConfinedFsCapBroker, DEFAULT_GREP_MAX_FILE_BYTES, DEFAULT_MAX_LIST_ENTRIES,
    DEFAULT_MAX_READ_BYTES, DEFAULT_MAX_WRITE_BYTES, DEFAULT_WORKSPACE_HANDLE, MAX_EXTRA_ROOTS,
    MAX_GLOB_RESULTS, MAX_GREP_FILES_SCANNED, MAX_GREP_MATCHES, MAX_GREP_TOTAL_BYTES,
    RootRegistrationPolicy,
};
pub use generic_redactor::{GENERIC_REDACTION_SENTINEL, scrub_generic_secret_patterns};
pub use http_broker::{
    BrokerSecretEntry, DEFAULT_CREDENTIAL_HEADER, DEFAULT_MAX_REDIRECTS,
    DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_TIMEOUT_MS, ScopedHttpCredentialBroker, canonical_origin,
    parse_canonical_origin, path_matches_prefixes,
};
pub use project_scope::{
    canonicalize_project_root, normalize_raw_project_root, project_context_scope,
    relocate_context_scope, relocate_nested_path,
};
pub use redactor::{
    DEFAULT_MAX_PATTERN_BYTES, MAX_PROTECTED_SECRET_BYTES, MIN_REDACTED_KEY_BYTES, ProtectedSecret,
    RedactorError, StreamingLiteralRedactor, redact_whole,
};
