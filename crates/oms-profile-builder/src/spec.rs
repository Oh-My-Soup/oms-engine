//! Declarative static profile specification (`ProfileSpec`, parsed from `oms-profile.toml`)
//! across all OMS v2 modular slots (RFC-0001 v5 §4.3, §4.4, §7 Phase 3).

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

use oms_contracts::{ArtifactDigest, ContractSlot, ModuleId, ModuleTransport, TrustClass};
use serde::{Deserialize, Serialize};

use crate::error::ProfileBuildError;

/// Supported schema version for `oms-profile.toml`.
pub const PROFILE_SCHEMA_VERSION: &str = "0.1.0";

/// Honest profile kind identifier emitted for linkage-probe & TCB attestation profile binaries.
pub const PROFILE_KIND_LINKAGE_PROBE_ATTESTATION: &str = "linkage_probe_attestation";

/// Profile kind identifier emitted for operational runtime profile bundles (workspace Cargo
/// profile spec, core crate linkage, and signed manifest; `interactive_agent_loop = false`).
pub const PROFILE_KIND_OPERATIONAL_RUNTIME: &str = "operational_runtime";

/// Maximum byte length for `profile_name` and `binary_name`.
pub const MAX_PROFILE_NAME_LEN: usize = 128;

/// Classification of the executable artifact emitted for a [`ProfileSpec`].
///
/// Supports both [`ProfileKind::LinkageProbeAttestation`] (verifying static Rust crate linkage
/// and serving embedded signed `TCB_BUILD_ATTESTATION.json`) and
/// [`ProfileKind::OperationalRuntime`] (generating a validated workspace Cargo profile spec,
/// `OPERATIONAL_RUNTIME_MANIFEST.json`, and full workspace TCB digest).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ProfileKind {
    /// Linkage-probe and signed TCB attestation binary with declared runtime module inventory.
    #[default]
    LinkageProbeAttestation,
    /// Operational runtime profile bundle linking core runtime/storage/memory/daemon crates with
    /// workspace Cargo profile spec and verified build manifest (`interactive_agent_loop = false`).
    OperationalRuntime,
}

/// Type alias for [`ProfileKind`] used by operational runtime profile builders.
pub type ProfileBuildKind = ProfileKind;

impl ProfileKind {
    /// Canonical `snake_case` profile kind label embedded in manifests, attestations, and CLI output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LinkageProbeAttestation => PROFILE_KIND_LINKAGE_PROBE_ATTESTATION,
            Self::OperationalRuntime => PROFILE_KIND_OPERATIONAL_RUNTIME,
        }
    }

    /// Returns `true` for [`ProfileKind::OperationalRuntime`] profile bundles (`false` for
    /// [`ProfileKind::LinkageProbeAttestation`] binaries).
    pub const fn is_operational_runtime(self) -> bool {
        matches!(self, Self::OperationalRuntime)
    }
}

fn default_profile_schema_version() -> String {
    PROFILE_SCHEMA_VERSION.to_owned()
}

fn default_true() -> bool {
    true
}

/// Execution boundary and packaging transport declared for a profile module entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileTransport {
    /// Statically linked Rust crate inside the runtime TCB (requires explicit `tcb-opt-in.toml` entry).
    #[serde(alias = "TrustedStatic")]
    TrustedStatic,
    /// Bundled out-of-process native RPC executable supervised under mandatory OS confinement.
    #[serde(alias = "ConfinedNative")]
    ConfinedNative,
    /// Bundled WebAssembly Component Model (`.wasm`) artifact executed in Wasmtime with resource caps.
    #[serde(alias = "ConfinedComponent")]
    ConfinedComponent,
}

impl ProfileTransport {
    /// Map this profile transport onto its enforceable [`oms_contracts::TrustClass`].
    pub const fn trust_class(self) -> TrustClass {
        match self {
            Self::TrustedStatic => TrustClass::TrustedStatic,
            Self::ConfinedNative => TrustClass::ConfinedNative,
            Self::ConfinedComponent => TrustClass::ConfinedComponent,
        }
    }

    /// Map this profile transport onto its [`oms_contracts::ModuleTransport`].
    pub(crate) const fn module_transport(self) -> ModuleTransport {
        match self {
            Self::TrustedStatic => ModuleTransport::StaticRust,
            Self::ConfinedNative => ModuleTransport::NativeRpcStdio,
            Self::ConfinedComponent => ModuleTransport::WasmComponent,
        }
    }

    /// Canonical `snake_case` identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TrustedStatic => "trusted_static",
            Self::ConfinedNative => "confined_native",
            Self::ConfinedComponent => "confined_component",
        }
    }
}

/// Registration adapter strategy used when wiring a module into the generated static profile binary.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationAdapterKind {
    /// Verify crate linkage (`use <crate> as _;`) and register descriptor metadata.
    #[default]
    CrateLink,
    /// Slot 1 (`oms_sdk::Provider`) trait constructor / adapter.
    ProviderTrait,
    /// Slot 2 (`oms_sdk::MemorySystem`) trait constructor / adapter.
    MemoryTrait,
    /// Slot 2 companion (`oms_sdk::TrajectoryObserver`) trait constructor / adapter.
    ObserverTrait,
    /// Slot 3 (`oms_sdk::Tool`) static Rust trait constructor / adapter.
    ToolTrait,
    /// Slot 5 (`oms_sdk::Middleware`) trait constructor / adapter.
    MiddlewareTrait,
    /// Slot 6 (`oms.frontend`) port constructor / adapter.
    FrontendPort,
    /// Bundled `ConfinedComponent` (`.wasm`) artifact descriptor.
    ConfinedComponentBundle,
    /// Bundled `ConfinedNative` RPC executable descriptor.
    ConfinedNativeBundle,
}

/// Logical slot category within [`ProfileSpec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileSlotKind {
    Provider,
    Memory,
    Observer,
    Tool,
    Middleware,
    Frontend,
}

impl ProfileSlotKind {
    /// Underlying OMS v2 [`ContractSlot`] (note: `Observer` is the RFC-0001 §4.4 Slot 2 companion).
    pub(crate) const fn contract_slot(self) -> ContractSlot {
        match self {
            Self::Provider => ContractSlot::Provider,
            Self::Memory | Self::Observer => ContractSlot::Memory,
            Self::Tool => ContractSlot::Tool,
            Self::Middleware => ContractSlot::Middleware,
            Self::Frontend => ContractSlot::Frontend,
        }
    }

    /// Stable `snake_case` label for generated descriptors and attestations.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Provider => "provider",
            Self::Memory => "memory",
            Self::Observer => "observer",
            Self::Tool => "tool",
            Self::Middleware => "middleware",
            Self::Frontend => "frontend",
        }
    }
}

/// Specification for a single module selected into a slot of [`ProfileSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileModuleSpec {
    /// Canonical OMS module identifier (e.g. `"oms/provider-openai"`).
    pub module_id: String,
    /// Cargo package/crate name (required when `transport == TrustedStatic`, e.g. `"oms-provider-openai"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crate_name: Option<String>,
    /// Optional Rust constructor or symbol probe expression type-checked under `#![forbid(unsafe_code)]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rust_constructor_expr: Option<String>,
    /// Registration adapter kind for static registry generation.
    #[serde(default)]
    pub registration_adapter: RegistrationAdapterKind,
    /// Path to the crate directory (`TrustedStatic`) or immutable binary/`.wasm` file (`Confined*`).
    pub source_path: PathBuf,
    /// Execution boundary (`trusted_static`, `confined_native`, or `confined_component`).
    pub transport: ProfileTransport,
    /// Expected 64-char lowercase hex SHA-256 (Merkle source-tree SHA-256 for `TrustedStatic`, file SHA-256 for `Confined*`).
    pub expected_tree_sha256: String,
}

impl ProfileModuleSpec {
    /// Convert `crate_name` (e.g. `"oms-provider-openai"`) into its valid Rust extern crate identifier
    /// (`"oms_provider_openai"`).
    pub(crate) fn rust_crate_ident(&self) -> Result<String, ProfileBuildError> {
        let raw = self.crate_name.as_deref().ok_or_else(|| {
            ProfileBuildError::InvalidProfileSpec(format!(
                "module `{}` with transport `{}` must specify `crate_name`",
                self.module_id,
                self.transport.as_str()
            ))
        })?;
        validate_crate_name(raw)?;
        Ok(raw.replace('-', "_"))
    }
}

/// Complete declarative static profile specification (`oms-profile.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileSpec {
    /// Schema version (`"0.1.0"`).
    #[serde(default = "default_profile_schema_version")]
    pub profile_schema_version: String,
    /// Validated profile identifier (`[a-z0-9_-]+`).
    pub profile_name: String,
    /// Output binary crate & executable name (`[a-z0-9_][a-z0-9_-]*`).
    pub binary_name: String,
    /// Path to the `oms-engine` workspace root containing `crates/oms-kernel` and `crates/oms-runtime`.
    pub engine_workspace_path: PathBuf,
    /// Path to the `oms-contracts` workspace root containing `crates/oms-contracts` and `crates/oms-sdk`.
    pub contracts_workspace_path: PathBuf,
    /// Link `oms-runtime` into the generated binary crate (defaults to `true`).
    #[serde(default = "default_true")]
    pub link_oms_runtime: bool,

    /// Slot 1 (`oms.provider`): selected model providers.
    #[serde(default)]
    pub providers: Vec<ProfileModuleSpec>,
    /// Slot 2 (`oms.memory`): optional retrieval/retention memory backend.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<ProfileModuleSpec>,
    /// Slot 2 companion: selected trajectory observers.
    #[serde(default)]
    pub observers: Vec<ProfileModuleSpec>,
    /// Slot 3 (`oms.tool`): selected tools (`TrustedStatic`, `ConfinedNative`, or `ConfinedComponent`).
    #[serde(default)]
    pub tools: Vec<ProfileModuleSpec>,
    /// Slot 5 (`oms.middleware`): selected middlewares and compaction/mode gates.
    #[serde(default)]
    pub middlewares: Vec<ProfileModuleSpec>,
    /// Slot 6 (`oms.frontend`): selected frontends.
    #[serde(default)]
    pub frontends: Vec<ProfileModuleSpec>,
}

impl ProfileSpec {
    /// Parse and validate an `oms-profile.toml` string.
    pub fn from_toml_str(input: &str) -> Result<Self, ProfileBuildError> {
        let spec: Self = toml::from_str(input)
            .map_err(|error| ProfileBuildError::TomlError(error.to_string()))?;
        spec.validate()?;
        Ok(spec)
    }

    /// Read, parse, and validate an `oms-profile.toml` file from disk (rejecting symlinks).
    pub fn from_toml_file(path: &Path) -> Result<Self, ProfileBuildError> {
        let inspect_path: PathBuf = path.components().collect();
        let meta = fs::symlink_metadata(&inspect_path)
            .map_err(|error| ProfileBuildError::io(path, error))?;
        if meta.file_type().is_symlink() || fs::read_link(&inspect_path).is_ok() {
            return Err(ProfileBuildError::SymlinkRejected {
                path: path.to_path_buf(),
            });
        }
        let raw = fs::read_to_string(&inspect_path)
            .map_err(|error| ProfileBuildError::io(path, error))?;
        Self::from_toml_str(&raw)
    }

    /// Serialize this validated `ProfileSpec` to deterministic pretty TOML.
    pub fn to_toml_string(&self) -> Result<String, ProfileBuildError> {
        self.validate()?;
        toml::to_string_pretty(self)
            .map_err(|error| ProfileBuildError::TomlError(error.to_string()))
    }

    /// Classification of the binary emitted by `oms-profile-builder` for this profile spec.
    ///
    /// Currently always [`ProfileKind::LinkageProbeAttestation`] (`"linkage_probe_attestation"`),
    /// honestly reflecting static linkage verification + TCB attestation + declared module
    /// inventory inspection rather than an interactive agent session loop.
    pub const fn profile_kind(&self) -> ProfileKind {
        ProfileKind::LinkageProbeAttestation
    }

    /// Canonical `snake_case` `profile_kind` string (`"linkage_probe_attestation"`).
    pub const fn profile_kind_str(&self) -> &'static str {
        self.profile_kind().as_str()
    }

    /// Return all `(ProfileSlotKind, &ProfileModuleSpec)` entries in canonical slot declaration order.
    pub(crate) fn all_modules(&self) -> Vec<(ProfileSlotKind, &ProfileModuleSpec)> {
        let mut out = Vec::new();
        for module in &self.providers {
            out.push((ProfileSlotKind::Provider, module));
        }
        if let Some(module) = &self.memory {
            out.push((ProfileSlotKind::Memory, module));
        }
        for module in &self.observers {
            out.push((ProfileSlotKind::Observer, module));
        }
        for module in &self.tools {
            out.push((ProfileSlotKind::Tool, module));
        }
        for module in &self.middlewares {
            out.push((ProfileSlotKind::Middleware, module));
        }
        for module in &self.frontends {
            out.push((ProfileSlotKind::Frontend, module));
        }
        out
    }

    /// Validate schema version, naming rules, SHA-256 syntax, and module uniqueness invariants.
    pub fn validate(&self) -> Result<(), ProfileBuildError> {
        if self.profile_schema_version != PROFILE_SCHEMA_VERSION {
            return Err(ProfileBuildError::InvalidProfileSpec(format!(
                "unsupported profile_schema_version `{}` (expected `{PROFILE_SCHEMA_VERSION}`)",
                self.profile_schema_version
            )));
        }
        validate_slug_identifier("profile_name", &self.profile_name, false)?;
        validate_slug_identifier("binary_name", &self.binary_name, true)?;

        if self.engine_workspace_path.as_os_str().is_empty() {
            return Err(ProfileBuildError::InvalidProfileSpec(
                "`engine_workspace_path` must not be empty".to_owned(),
            ));
        }
        if self.contracts_workspace_path.as_os_str().is_empty() {
            return Err(ProfileBuildError::InvalidProfileSpec(
                "`contracts_workspace_path` must not be empty".to_owned(),
            ));
        }

        let mut seen_module_ids = BTreeSet::new();
        let mut seen_crates: BTreeMap<String, (&Path, &str)> = BTreeMap::new();

        for (slot_kind, module) in self.all_modules() {
            ModuleId::new(&module.module_id).map_err(|error| {
                ProfileBuildError::InvalidProfileSpec(format!(
                    "invalid module_id `{}` in slot `{}`: {error}",
                    module.module_id,
                    slot_kind.as_str()
                ))
            })?;

            if !seen_module_ids.insert(module.module_id.clone()) {
                return Err(ProfileBuildError::InvalidProfileSpec(format!(
                    "duplicate module_id `{}` in profile `{}`",
                    module.module_id, self.profile_name
                )));
            }

            ArtifactDigest::from_hex(&module.expected_tree_sha256).map_err(|error| {
                ProfileBuildError::InvalidProfileSpec(format!(
                    "invalid expected_tree_sha256 for module `{}`: {error}",
                    module.module_id
                ))
            })?;

            if module.source_path.as_os_str().is_empty() {
                return Err(ProfileBuildError::InvalidProfileSpec(format!(
                    "empty source_path for module `{}`",
                    module.module_id
                )));
            }

            match module.transport {
                ProfileTransport::TrustedStatic => {
                    let crate_name = module.crate_name.as_deref().ok_or_else(|| {
                        ProfileBuildError::InvalidProfileSpec(format!(
                            "TrustedStatic module `{}` must declare `crate_name`",
                            module.module_id
                        ))
                    })?;
                    validate_crate_name(crate_name)?;

                    if let Some(expr) = &module.rust_constructor_expr {
                        validate_rust_constructor_expr(expr).map_err(|error| {
                            ProfileBuildError::InvalidProfileSpec(format!(
                                "invalid rust_constructor_expr for module `{}`: {error}",
                                module.module_id
                            ))
                        })?;
                    }

                    if let Some((prev_path, prev_digest)) = seen_crates.get(crate_name) {
                        if *prev_path != module.source_path.as_path()
                            || *prev_digest != module.expected_tree_sha256.as_str()
                        {
                            return Err(ProfileBuildError::InvalidProfileSpec(format!(
                                "conflicting definitions for static crate `{crate_name}` across slots"
                            )));
                        }
                    } else {
                        seen_crates.insert(
                            crate_name.to_owned(),
                            (
                                module.source_path.as_path(),
                                module.expected_tree_sha256.as_str(),
                            ),
                        );
                    }
                }
                ProfileTransport::ConfinedNative | ProfileTransport::ConfinedComponent => {
                    if module.rust_constructor_expr.is_some() {
                        return Err(ProfileBuildError::InvalidProfileSpec(format!(
                            "confined module `{}` (`{}`) cannot specify `rust_constructor_expr`",
                            module.module_id,
                            module.transport.as_str()
                        )));
                    }
                }
            }
        }

        Ok(())
    }
}

/// Validate `[a-z0-9_-]+` (and if ` disallow_leading_hyphen_or_digit_for_cargo` is set, prevent leading `-`).
pub(crate) fn validate_slug_identifier(
    field: &str,
    value: &str,
    is_binary_name: bool,
) -> Result<(), ProfileBuildError> {
    if value.is_empty() {
        return Err(ProfileBuildError::InvalidProfileSpec(format!(
            "`{field}` must not be empty"
        )));
    }
    if value.len() > MAX_PROFILE_NAME_LEN {
        return Err(ProfileBuildError::InvalidProfileSpec(format!(
            "`{field}` length {} exceeds maximum {MAX_PROFILE_NAME_LEN}",
            value.len()
        )));
    }
    if !value
        .bytes()
        .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
    {
        return Err(ProfileBuildError::InvalidProfileSpec(format!(
            "`{field}` (`{value}`) must match `[a-z0-9_-]+`"
        )));
    }
    if is_binary_name
        && (value.starts_with('-')
            || value
                .bytes()
                .next()
                .is_some_and(|byte| byte.is_ascii_digit()))
    {
        return Err(ProfileBuildError::InvalidProfileSpec(format!(
            "`{field}` (`{value}`) must start with `[a-z_]` for Cargo package/binary compatibility"
        )));
    }
    Ok(())
}

/// Validate a Cargo crate name (`[a-zA-Z_][a-zA-Z0-9_-]*`).
pub(crate) fn validate_crate_name(name: &str) -> Result<(), ProfileBuildError> {
    if name.is_empty() || name.len() > MAX_PROFILE_NAME_LEN {
        return Err(ProfileBuildError::InvalidProfileSpec(format!(
            "invalid crate_name `{name}`: must be 1..={MAX_PROFILE_NAME_LEN} chars"
        )));
    }
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return Err(ProfileBuildError::InvalidProfileSpec(
            "crate_name must not be empty".to_owned(),
        ));
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return Err(ProfileBuildError::InvalidProfileSpec(format!(
            "invalid crate_name `{name}`: must start with ASCII letter or `_`"
        )));
    }
    if !bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-') {
        return Err(ProfileBuildError::InvalidProfileSpec(format!(
            "invalid crate_name `{name}`: only `[a-zA-Z0-9_-]` are permitted"
        )));
    }
    Ok(())
}

/// Strictly validate `rust_constructor_expr` against the pure Rust path or zero-arg
/// call grammar: `ident ("::" ident)* ("()")?`, where `ident` matches `[A-Za-z_][A-Za-z0-9_]*`.
///
/// Rejects arbitrary Rust syntax (braces, semicolons, quotes, macros `!`, arguments,
/// whitespace, keywords such as `unsafe`, `crate`, `self`, `super`, etc.).
pub(crate) fn validate_rust_constructor_expr(expr: &str) -> Result<(), ProfileBuildError> {
    const MAX_CONSTRUCTOR_EXPR_LEN: usize = 512;
    const FORBIDDEN_KEYWORDS: &[&str] = &[
        "abstract",
        "as",
        "async",
        "await",
        "become",
        "box",
        "break",
        "const",
        "continue",
        "crate",
        "do",
        "dyn",
        "else",
        "enum",
        "extern",
        "false",
        "final",
        "fn",
        "for",
        "if",
        "impl",
        "in",
        "let",
        "loop",
        "macro",
        "macro_rules",
        "match",
        "mod",
        "move",
        "mut",
        "override",
        "priv",
        "pub",
        "ref",
        "return",
        "self",
        "Self",
        "static",
        "struct",
        "super",
        "trait",
        "true",
        "try",
        "type",
        "typeof",
        "unsafe",
        "unsized",
        "use",
        "virtual",
        "where",
        "while",
        "yield",
    ];

    if expr.is_empty() || expr.len() > MAX_CONSTRUCTOR_EXPR_LEN {
        return Err(ProfileBuildError::InvalidProfileSpec(format!(
            "rust_constructor_expr must be 1..={MAX_CONSTRUCTOR_EXPR_LEN} ASCII characters"
        )));
    }

    let path_part = expr.strip_suffix("()").unwrap_or(expr);
    if path_part.is_empty() || path_part.starts_with(':') || path_part.ends_with(':') {
        return Err(ProfileBuildError::InvalidProfileSpec(format!(
            "rust_constructor_expr `{expr}` must match `ident (:: ident)* (\"()\")?`"
        )));
    }

    for segment in path_part.split("::") {
        if segment.is_empty() {
            return Err(ProfileBuildError::InvalidProfileSpec(format!(
                "rust_constructor_expr `{expr}` contains an empty path segment"
            )));
        }
        let mut bytes = segment.bytes();
        let Some(first) = bytes.next() else {
            return Err(ProfileBuildError::InvalidProfileSpec(format!(
                "rust_constructor_expr `{expr}` contains an empty path segment"
            )));
        };
        if !(first.is_ascii_alphabetic() || first == b'_') {
            return Err(ProfileBuildError::InvalidProfileSpec(format!(
                "rust_constructor_expr `{expr}` segment `{segment}` must start with `[A-Za-z_]`"
            )));
        }
        if !bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_') {
            return Err(ProfileBuildError::InvalidProfileSpec(format!(
                "rust_constructor_expr `{expr}` segment `{segment}` contains disallowed characters"
            )));
        }
        if FORBIDDEN_KEYWORDS.contains(&segment) {
            return Err(ProfileBuildError::InvalidProfileSpec(format!(
                "rust_constructor_expr `{expr}` contains forbidden keyword `{segment}`"
            )));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_profile_name_regex_and_pascal_case_transport_aliases() {
        let bad_toml = r#"
profile_schema_version = "0.1.0"
profile_name = "Invalid_Upper"
binary_name = "oms-bin"
engine_workspace_path = "/tmp/engine"
contracts_workspace_path = "/tmp/contracts"
"#;
        let err =
            ProfileSpec::from_toml_str(bad_toml).expect_err("uppercase profile_name rejected");
        assert!(matches!(err, ProfileBuildError::InvalidProfileSpec(_)));

        let pascal_toml = format!(
            r#"
profile_schema_version = "0.1.0"
profile_name = "valid_profile-01"
binary_name = "oms_valid_bin"
engine_workspace_path = "/tmp/engine"
contracts_workspace_path = "/tmp/contracts"

[[tools]]
module_id = "oms/tool-wasm"
source_path = "/tmp/tool.wasm"
transport = "ConfinedComponent"
expected_tree_sha256 = "{}"
"#,
            "a".repeat(64)
        );
        let parsed = ProfileSpec::from_toml_str(&pascal_toml).expect("PascalCase transport alias");
        assert_eq!(
            parsed.tools[0].transport,
            ProfileTransport::ConfinedComponent
        );
    }
}
