//! Lazy `xd://` virtual tool device mounting, strict URI parsing, catalog management, and
//! authorization-preserving dispatch (`R13`).
//!
//! # Security Invariant (`R13`)
//! [`MountMode::LazyXdev`] controls presentation only — it NEVER bypasses runtime authorization,
//! capability admission, JSON Schema validation, restricted-path checks, approval binding, or
//! pre-I/O epoch revalidation. Every call resolved through [`resolve_lazy_tool`] and dispatched
//! via [`XdevDispatcher`] is funneled through [`SessionCoordinator`]'s exact
//! `Proposed -> Prepared -> Authorized -> DispatchCommitted` runtime pipeline.

use std::{
    collections::{BTreeMap, btree_map::Entry},
    fmt::{self, Display, Formatter},
    str::FromStr,
};

use oms_contracts::{
    EffectId, EffectLifecycleState, LogicalCallId, MountMode as ContractMountMode, ToolDescriptor,
    ToolOutcome, TurnId,
};
use oms_sdk::{CancelSignal, sanitize_terminal_text};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use thiserror::Error;

use crate::{
    coordinator::SessionCoordinator,
    error::RuntimeError,
    tool_host::{RegisteredTool, ToolRegistry},
};

/// Canonical URI scheme prefix for lazy virtual tool devices.
pub const XDEV_SCHEME_PREFIX: &str = "xd://";

/// Maximum permitted total UTF-8 byte length for a canonical `xd://<namespace>/<tool>` URI (`CS-37`).
pub const MAX_XDEV_URI_BYTES: usize = 256;

/// Maximum permitted UTF-8 byte length for a single `xd://` namespace or tool segment (`CS-37`).
pub const MAX_XDEV_SEGMENT_BYTES: usize = 128;

/// Maximum number of tool entries permitted inside one [`LazyToolCatalog`] (`CS-37`).
pub const MAX_LAZY_CATALOG_ENTRIES: usize = 1_024;

/// Maximum UTF-8 byte length for a sanitized single-line catalog summary (`CS-37`).
pub const MAX_LAZY_SUMMARY_BYTES: usize = 256;

/// Typed fail-closed error surface for `xd://` URI parsing, catalog management, resolution,
/// and authorized dispatch.
#[derive(Debug, Error)]
pub enum XdevError {
    #[error("invalid xdev URI `{raw}`: {reason}")]
    InvalidUri { raw: String, reason: &'static str },

    #[error("lazy tool catalog capacity limit ({limit}) exceeded")]
    CatalogLimitExceeded { limit: usize },

    #[error("lazy tool URI `{uri}` is already registered in catalog")]
    DuplicateEntry { uri: String },

    #[error("lazy tool `{uri}` not found in catalog")]
    ToolNotFound { uri: String },

    #[error("resolved lazy tool handler `{tool_id}` is not registered in ToolRegistry")]
    HandlerNotRegistered { tool_id: String },

    #[error("resolved lazy tool `{tool_id}` is unavailable: {reason}")]
    ToolStopped { tool_id: String, reason: String },

    #[error(
        "catalog metadata mismatch for `{uri}`: expected tool_id `{expected_tool_id}`, found `{actual_tool_id}`"
    )]
    MetadataMismatch {
        uri: String,
        expected_tool_id: String,
        actual_tool_id: String,
    },

    #[error("invalid xdev argument: {0}")]
    InvalidArgument(String),

    #[error("runtime dispatch error: {0}")]
    Runtime(#[from] RuntimeError),
}

/// Mounting policy controlling whether a tool ships eagerly in the top-level model schema surface
/// or lazily on demand behind `xd://<namespace>/<tool>`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MountMode {
    /// Mounted eagerly in the top-level tool schema array.
    #[default]
    Eager,
    /// Unmounted from the top-level tool schema array and resolved lazily via `xd://`.
    LazyXdev,
}

impl MountMode {
    /// Returns `true` if the tool is mounted eagerly in the top-level schema surface.
    pub const fn is_eager(self) -> bool {
        matches!(self, Self::Eager)
    }

    /// Returns `true` if the tool is mounted lazily behind `xd://`.
    pub const fn is_lazy(self) -> bool {
        matches!(self, Self::LazyXdev)
    }
}

impl From<ContractMountMode> for MountMode {
    fn from(mode: ContractMountMode) -> Self {
        match mode {
            ContractMountMode::TopLevel => Self::Eager,
            ContractMountMode::LazyXdev => Self::LazyXdev,
        }
    }
}

impl From<MountMode> for ContractMountMode {
    fn from(mode: MountMode) -> Self {
        match mode {
            MountMode::Eager => Self::TopLevel,
            MountMode::LazyXdev => Self::LazyXdev,
        }
    }
}

/// Strictly validated virtual tool device URI of the form `xd://<namespace>/<tool>`.
///
/// Rejects path traversal (`..`, `.`), leading dots, whitespace, ASCII/Unicode control
/// characters, empty or extra segments, queries (`?`), fragments (`#`), backslashes, and
/// percent-encoding.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct XdevUri {
    canonical: String,
    namespace_end: usize,
}

impl XdevUri {
    /// Strictly parse a raw `xd://<namespace>/<tool>` URI string.
    pub fn parse(raw: &str) -> Result<Self, XdevError> {
        if raw.is_empty() {
            return Err(XdevError::InvalidUri {
                raw: raw.to_owned(),
                reason: "URI must not be empty",
            });
        }
        if raw.len() > MAX_XDEV_URI_BYTES {
            return Err(XdevError::InvalidUri {
                raw: raw.to_owned(),
                reason: "URI exceeds maximum byte length",
            });
        }
        if raw.chars().any(is_disallowed_uri_char) {
            return Err(XdevError::InvalidUri {
                raw: raw.to_owned(),
                reason: "URI must not contain whitespace or control characters",
            });
        }
        let Some(rest) = raw.strip_prefix(XDEV_SCHEME_PREFIX) else {
            return Err(XdevError::InvalidUri {
                raw: raw.to_owned(),
                reason: "URI must start with lowercase `xd://`",
            });
        };
        let mut parts = rest.split('/');
        let Some(namespace) = parts.next() else {
            return Err(XdevError::InvalidUri {
                raw: raw.to_owned(),
                reason: "URI is missing `<namespace>` segment",
            });
        };
        let Some(tool) = parts.next() else {
            return Err(XdevError::InvalidUri {
                raw: raw.to_owned(),
                reason: "URI must have exact `<namespace>/<tool>` form",
            });
        };
        if parts.next().is_some() {
            return Err(XdevError::InvalidUri {
                raw: raw.to_owned(),
                reason: "URI must not contain extra path segments",
            });
        }
        validate_uri_segment(raw, namespace)?;
        validate_uri_segment(raw, tool)?;

        let namespace_end = XDEV_SCHEME_PREFIX
            .len()
            .checked_add(namespace.len())
            .ok_or_else(|| XdevError::InvalidUri {
                raw: raw.to_owned(),
                reason: "URI length overflow",
            })?;
        Ok(Self {
            canonical: raw.to_owned(),
            namespace_end,
        })
    }

    /// Construct a strictly validated [`XdevUri`] from separate `namespace` and `tool` segments.
    pub fn new(namespace: &str, tool: &str) -> Result<Self, XdevError> {
        let candidate = format!("{XDEV_SCHEME_PREFIX}{namespace}/{tool}");
        Self::parse(&candidate)
    }

    /// Namespace segment of `xd://<namespace>/<tool>`.
    pub fn namespace(&self) -> &str {
        self.canonical
            .get(XDEV_SCHEME_PREFIX.len()..self.namespace_end)
            .unwrap_or("")
    }

    /// Tool segment of `xd://<namespace>/<tool>`.
    pub fn tool(&self) -> &str {
        let start = self.namespace_end.saturating_add(1);
        self.canonical.get(start..).unwrap_or("")
    }

    /// Canonical `xd://<namespace>/<tool>` string slice.
    pub fn as_str(&self) -> &str {
        &self.canonical
    }
}

impl Display for XdevUri {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.canonical)
    }
}

impl FromStr for XdevUri {
    type Err = XdevError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::parse(raw)
    }
}

impl Serialize for XdevUri {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.canonical)
    }
}

impl<'de> Deserialize<'de> for XdevUri {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Metadata entry stored in a [`LazyToolCatalog`] mapping an [`XdevUri`] to a canonical tool ID.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LazyToolEntry {
    pub uri: XdevUri,
    pub tool_id: String,
    pub mount_mode: MountMode,
    pub summary: String,
    pub descriptor: ToolDescriptor,
}

/// Bounded deterministic catalog of virtual `xd://` tool entries for discovery and lazy resolution.
#[derive(Debug, Clone, Default)]
pub struct LazyToolCatalog {
    entries: BTreeMap<XdevUri, LazyToolEntry>,
}

impl LazyToolCatalog {
    /// Construct an empty [`LazyToolCatalog`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a tool entry using the mount mode declared on `descriptor`.
    pub fn register(
        &mut self,
        uri: XdevUri,
        descriptor: ToolDescriptor,
        summary: Option<&str>,
    ) -> Result<&LazyToolEntry, XdevError> {
        if self.entries.len() >= MAX_LAZY_CATALOG_ENTRIES {
            return Err(XdevError::CatalogLimitExceeded {
                limit: MAX_LAZY_CATALOG_ENTRIES,
            });
        }
        if self.entries.contains_key(&uri) {
            return Err(XdevError::DuplicateEntry {
                uri: uri.as_str().to_owned(),
            });
        }
        if descriptor.tool_id.trim().is_empty() {
            return Err(XdevError::InvalidArgument(
                "lazy tool descriptor tool_id must not be empty".to_owned(),
            ));
        }

        let mount_mode = MountMode::from(descriptor.mount_mode);
        let sanitized_desc;
        let raw_summary = if let Some(explicit) = summary {
            explicit
        } else {
            sanitized_desc = sanitize_terminal_text(&descriptor.description);
            sanitized_desc
                .lines()
                .find(|line| !line.trim().is_empty())
                .unwrap_or(descriptor.tool_id.as_str())
        };
        let sanitized_summary = sanitize_summary(raw_summary, &descriptor.tool_id);
        let entry = LazyToolEntry {
            uri: uri.clone(),
            tool_id: descriptor.tool_id.clone(),
            mount_mode,
            summary: sanitized_summary,
            descriptor,
        };
        match self.entries.entry(uri) {
            Entry::Vacant(vacant) => Ok(vacant.insert(entry)),
            Entry::Occupied(occupied) => Err(XdevError::DuplicateEntry {
                uri: occupied.key().as_str().to_owned(),
            }),
        }
    }

    /// Register a tool entry explicitly mounted as [`MountMode::LazyXdev`].
    pub fn register_lazy(
        &mut self,
        uri: XdevUri,
        mut descriptor: ToolDescriptor,
        summary: Option<&str>,
    ) -> Result<&LazyToolEntry, XdevError> {
        descriptor.mount_mode = ContractMountMode::LazyXdev;
        self.register(uri, descriptor, summary)
    }

    /// Look up a catalog entry by its parsed [`XdevUri`].
    pub fn get(&self, uri: &XdevUri) -> Option<&LazyToolEntry> {
        self.entries.get(uri)
    }

    /// Look up a catalog entry by its canonical `tool_id`.
    pub fn get_by_tool_id(&self, tool_id: &str) -> Option<&LazyToolEntry> {
        self.entries.values().find(|entry| entry.tool_id == tool_id)
    }

    /// Remove a catalog entry by [`XdevUri`].
    pub fn remove(&mut self, uri: &XdevUri) -> Option<LazyToolEntry> {
        self.entries.remove(uri)
    }

    /// Number of entries in this catalog.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no entries are registered in this catalog.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Iterate over all catalog entries in deterministic URI order.
    pub fn entries(&self) -> impl Iterator<Item = &LazyToolEntry> {
        self.entries.values()
    }

    /// Return all entries mounted with [`MountMode::LazyXdev`] in deterministic URI order.
    pub fn lazy_entries(&self) -> Vec<&LazyToolEntry> {
        self.entries
            .values()
            .filter(|entry| entry.mount_mode.is_lazy())
            .collect()
    }

    /// Render a compact single-line-per-device discovery listing for lazy tools.
    pub fn render_listing(&self) -> String {
        let lazy = self.lazy_entries();
        let mut lines = Vec::with_capacity(lazy.len().saturating_add(1));
        lines.push(format!(
            "{XDEV_SCHEME_PREFIX} {} mounted lazy tool device(s).",
            lazy.len()
        ));
        for entry in lazy {
            lines.push(format!("{}  {}", entry.uri, entry.summary));
        }
        lines.join("\n")
    }

    /// Render terminal-sanitized documentation and JSON Schema for one cataloged device (`CS-55`).
    pub fn render_docs(&self, uri: &XdevUri) -> Result<String, XdevError> {
        let entry = self.get(uri).ok_or_else(|| XdevError::ToolNotFound {
            uri: uri.as_str().to_owned(),
        })?;
        let schema_pretty = serde_json::to_string_pretty(&entry.descriptor.input_schema_json)
            .map_err(|error| XdevError::InvalidArgument(format!("invalid tool schema: {error}")))?;
        let safe_tool_id = sanitize_terminal_text(&entry.tool_id);
        let safe_description = sanitize_terminal_text(&entry.descriptor.description);
        let safe_schema = sanitize_terminal_text(&schema_pretty);
        Ok(format!(
            "# {} ({safe_tool_id})\n\n{safe_description}\n\n## Schema\n```json\n{safe_schema}\n```",
            entry.uri
        ))
    }
}

/// Resolved binding between a validated `xd://` catalog entry and its registered runtime handler.
#[derive(Debug, Clone)]
pub struct ResolvedLazyTool {
    pub uri: XdevUri,
    pub mount_mode: MountMode,
    pub entry: LazyToolEntry,
    pub registered: RegisteredTool,
}

/// Strictly parse `raw_uri`, look up its metadata in `catalog`, and resolve the registered
/// runtime handler in `registry` without executing any I/O or bypassing authorization.
pub fn resolve_lazy_tool(
    raw_uri: &str,
    catalog: &LazyToolCatalog,
    registry: &ToolRegistry,
) -> Result<ResolvedLazyTool, XdevError> {
    let uri = XdevUri::parse(raw_uri)?;
    let entry = catalog
        .get(&uri)
        .ok_or_else(|| XdevError::ToolNotFound {
            uri: uri.as_str().to_owned(),
        })?
        .clone();
    let registered = registry
        .get(&entry.tool_id)
        .ok_or_else(|| XdevError::HandlerNotRegistered {
            tool_id: entry.tool_id.clone(),
        })?
        .clone();
    if let Some(reason) = registered.stop_reason() {
        return Err(XdevError::ToolStopped {
            tool_id: entry.tool_id,
            reason,
        });
    }
    if registered.descriptor.tool_id != entry.tool_id {
        return Err(XdevError::MetadataMismatch {
            uri: uri.as_str().to_owned(),
            expected_tool_id: entry.tool_id,
            actual_tool_id: registered.descriptor.tool_id,
        });
    }
    Ok(ResolvedLazyTool {
        uri,
        mount_mode: entry.mount_mode,
        entry,
        registered,
    })
}

/// Outcome of dispatching a lazy `xd://` tool call through [`SessionCoordinator`]'s full
/// `Proposed -> Prepared -> Authorized -> DispatchCommitted` runtime pipeline.
#[derive(Debug, Clone, PartialEq)]
pub struct XdevDispatchOutcome {
    pub uri: XdevUri,
    pub tool_id: String,
    pub mount_mode: MountMode,
    pub turn_id: TurnId,
    pub effect_id: EffectId,
    pub logical_call_id: LogicalCallId,
    pub outcome: ToolOutcome,
    /// Exact kernel lifecycle states observed in order across the authorization & dispatch flow.
    pub lifecycle_trace: Vec<EffectLifecycleState>,
    /// `true` only if the call passed policy, capability admission, and trusted approval.
    pub authorized: bool,
    /// `true` only if the call reached durable `DispatchCommitted` in SQLite WAL before I/O.
    pub dispatch_committed: bool,
}

/// Resolver and authorization-preserving dispatcher for `xd://` lazy tool devices.
#[derive(Debug, Clone, Default)]
pub struct XdevDispatcher {
    catalog: LazyToolCatalog,
}

impl XdevDispatcher {
    /// Construct a new [`XdevDispatcher`] backed by `catalog`.
    pub const fn new(catalog: LazyToolCatalog) -> Self {
        Self { catalog }
    }

    /// Borrow the underlying [`LazyToolCatalog`].
    pub const fn catalog(&self) -> &LazyToolCatalog {
        &self.catalog
    }

    /// Mutably borrow the underlying [`LazyToolCatalog`].
    pub const fn catalog_mut(&mut self) -> &mut LazyToolCatalog {
        &mut self.catalog
    }

    /// Strictly parse `raw_uri` and resolve its catalog metadata and registered handler.
    pub fn resolve(
        &self,
        raw_uri: &str,
        registry: &ToolRegistry,
    ) -> Result<ResolvedLazyTool, XdevError> {
        resolve_lazy_tool(raw_uri, &self.catalog, registry)
    }

    /// Render the discovery listing of mounted lazy tools.
    pub fn list_devices(&self) -> String {
        self.catalog.render_listing()
    }

    /// Render documentation and schema for `raw_uri` after strict URI validation.
    pub fn describe(&self, raw_uri: &str) -> Result<String, XdevError> {
        let uri = XdevUri::parse(raw_uri)?;
        self.catalog.render_docs(&uri)
    }

    /// Resolve `raw_uri` and funnel the invocation strictly through `coordinator`'s
    /// `Proposed -> Prepared -> Authorized -> DispatchCommitted` approval and capability pipeline
    /// (`R13`).
    pub async fn dispatch(
        &self,
        coordinator: &mut SessionCoordinator,
        raw_uri: &str,
        arguments_json: Value,
        cancel: CancelSignal,
    ) -> Result<XdevDispatchOutcome, XdevError> {
        let resolved = resolve_lazy_tool(raw_uri, &self.catalog, coordinator.tools())?;
        coordinator
            .execute_authorized_xdev_call(&resolved, arguments_json, cancel)
            .await
            .map_err(XdevError::from)
    }
}

fn is_disallowed_uri_char(ch: char) -> bool {
    ch.is_whitespace() || ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}')
}

fn validate_uri_segment(raw: &str, segment: &str) -> Result<(), XdevError> {
    if segment.is_empty() {
        return Err(XdevError::InvalidUri {
            raw: raw.to_owned(),
            reason: "URI segment must not be empty",
        });
    }
    if segment.len() > MAX_XDEV_SEGMENT_BYTES {
        return Err(XdevError::InvalidUri {
            raw: raw.to_owned(),
            reason: "URI segment exceeds maximum byte length",
        });
    }
    if segment == "." || segment == ".." || segment.contains("..") || segment.starts_with('.') {
        return Err(XdevError::InvalidUri {
            raw: raw.to_owned(),
            reason: "URI segment must not contain path traversal or leading dot",
        });
    }
    let valid_start = segment
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric);
    let valid_bytes = segment
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
    if !valid_start || !valid_bytes {
        return Err(XdevError::InvalidUri {
            raw: raw.to_owned(),
            reason: "URI segment must start with [A-Za-z0-9] and contain only [A-Za-z0-9._-]",
        });
    }
    Ok(())
}

fn sanitize_summary(raw: &str, fallback: &str) -> String {
    let cleaned = collapse_single_line_bounded(&sanitize_terminal_text(raw));
    if cleaned.is_empty() {
        collapse_single_line_bounded(&sanitize_terminal_text(fallback))
    } else {
        cleaned
    }
}

fn collapse_single_line_bounded(text: &str) -> String {
    let mut cleaned = String::with_capacity(text.len().min(MAX_LAZY_SUMMARY_BYTES));
    let mut prev_space = true;
    for ch in text.chars() {
        let mapped =
            if ch.is_control() || ch.is_whitespace() || matches!(ch, '\u{2028}' | '\u{2029}') {
                ' '
            } else {
                ch
            };
        if mapped == ' ' {
            if !prev_space {
                if cleaned.len().saturating_add(1) > MAX_LAZY_SUMMARY_BYTES {
                    break;
                }
                cleaned.push(' ');
                prev_space = true;
            }
        } else {
            if cleaned.len().saturating_add(mapped.len_utf8()) > MAX_LAZY_SUMMARY_BYTES {
                break;
            }
            cleaned.push(mapped);
            prev_space = false;
        }
    }
    cleaned.trim_end().to_owned()
}
