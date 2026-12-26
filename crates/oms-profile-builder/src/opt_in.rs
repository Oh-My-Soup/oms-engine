//! Mandatory explicit operator TCB opt-in manifest (`TcbOptInManifest`, parsed from `tcb-opt-in.toml`)
//! and fail-closed verification gate for `TrustedStatic` modules (RFC-0001 v5 §4.3, §7 Phase 3).

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

use oms_contracts::{ArtifactDigest, ModuleId};
use serde::{Deserialize, Serialize};

use crate::{
    error::ProfileBuildError,
    spec::{
        ProfileModuleSpec, ProfileTransport, validate_crate_name, validate_rust_constructor_expr,
        validate_slug_identifier,
    },
    tcb_audit::{CrateTcbAudit, audit_crate_tcb, expr_contains_unsafe},
};

/// Supported schema version for `tcb-opt-in.toml`.
pub const TCB_OPT_IN_SCHEMA_VERSION: &str = "0.1.0";

fn default_opt_in_schema_version() -> String {
    TCB_OPT_IN_SCHEMA_VERSION.to_owned()
}

/// Single operator approval record authorizing one `TrustedStatic` crate to link into the runtime TCB.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcbApprovalEntry {
    /// Optional explicit profile name assertion on the entry (when present, must match manifest `profile_name`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_name: Option<String>,
    /// Canonical OMS module identifier (e.g. `"oms/provider-openai"`).
    pub module_id: String,
    /// Exact Cargo crate name (e.g. `"oms-provider-openai"`).
    pub crate_name: String,
    /// Approved canonical Merkle SHA-256 hex digest of the crate source tree.
    pub approved_tree_sha256: String,
    /// Explicit opt-in for crates carrying a compile-time `build.rs` script (defaults to `false`).
    #[serde(default)]
    pub allow_build_script: bool,
    /// Exact SHA-256 hex digest of the approved `build.rs` script (required when `allow_build_script = true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_script_sha256: Option<String>,
    /// Explicit opt-in for crates lacking `#![forbid(unsafe_code)]` or using `unsafe` (defaults to `false` -> fail closed).
    #[serde(default)]
    pub allow_unsafe_in_tcb: bool,
    /// Explicit opt-in for `proc-macro = true` crates (defaults to `false` -> fail closed).
    #[serde(default)]
    pub allow_proc_macro: bool,
    /// Explicitly approved pure-path / zero-arg `rust_constructor_expr` (required to match
    /// `ProfileModuleSpec::rust_constructor_expr` whenever the profile specifies one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_constructor_expr: Option<String>,
    /// Optional human audit rationale recorded by the operator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub justification: Option<String>,
}

/// Parsed `tcb-opt-in.toml` operator approval manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcbOptInManifest {
    /// Schema version (`"0.1.0"`).
    #[serde(default = "default_opt_in_schema_version")]
    pub opt_in_schema_version: String,
    /// Target `profile_name` for which these TCB approvals apply.
    pub profile_name: String,
    /// Operator identity or audit ticket reference.
    #[serde(default)]
    pub approved_by: String,
    /// Explicit approval entries for `TrustedStatic` crates.
    #[serde(default)]
    pub approved_modules: Vec<TcbApprovalEntry>,
}

impl TcbOptInManifest {
    /// Parse and validate a `tcb-opt-in.toml` string.
    pub fn from_toml_str(input: &str) -> Result<Self, ProfileBuildError> {
        let manifest: Self = toml::from_str(input)
            .map_err(|error| ProfileBuildError::TomlError(error.to_string()))?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Read, parse, and validate a `tcb-opt-in.toml` file from disk (rejecting symlinks).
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

    /// Serialize this manifest to deterministic pretty TOML.
    pub fn to_toml_string(&self) -> Result<String, ProfileBuildError> {
        self.validate()?;
        toml::to_string_pretty(self)
            .map_err(|error| ProfileBuildError::TomlError(error.to_string()))
    }

    /// Validate schema version, identifiers, SHA-256 digests, and duplicate entry constraints.
    pub fn validate(&self) -> Result<(), ProfileBuildError> {
        if self.opt_in_schema_version != TCB_OPT_IN_SCHEMA_VERSION {
            return Err(ProfileBuildError::InvalidOptInManifest(format!(
                "unsupported opt_in_schema_version `{}` (expected `{TCB_OPT_IN_SCHEMA_VERSION}`)",
                self.opt_in_schema_version
            )));
        }
        validate_slug_identifier("profile_name", &self.profile_name, false).map_err(|error| {
            ProfileBuildError::InvalidOptInManifest(format!("invalid `profile_name`: {error}"))
        })?;

        let mut seen = BTreeSet::new();
        for entry in &self.approved_modules {
            if let Some(entry_profile) = &entry.profile_name {
                if entry_profile != &self.profile_name {
                    return Err(ProfileBuildError::InvalidOptInManifest(format!(
                        "entry for module `{}` has profile_name `{entry_profile}` != manifest profile_name `{}`",
                        entry.module_id, self.profile_name
                    )));
                }
            }
            ModuleId::new(&entry.module_id).map_err(|error| {
                ProfileBuildError::InvalidOptInManifest(format!(
                    "invalid module_id `{}`: {error}",
                    entry.module_id
                ))
            })?;
            validate_crate_name(&entry.crate_name).map_err(|error| {
                ProfileBuildError::InvalidOptInManifest(format!(
                    "invalid crate_name `{}`: {error}",
                    entry.crate_name
                ))
            })?;
            ArtifactDigest::from_hex(&entry.approved_tree_sha256).map_err(|error| {
                ProfileBuildError::InvalidOptInManifest(format!(
                    "invalid approved_tree_sha256 for module `{}`: {error}",
                    entry.module_id
                ))
            })?;
            if let Some(bs_sha) = &entry.build_script_sha256 {
                ArtifactDigest::from_hex(bs_sha).map_err(|error| {
                    ProfileBuildError::InvalidOptInManifest(format!(
                        "invalid build_script_sha256 for module `{}`: {error}",
                        entry.module_id
                    ))
                })?;
            }
            if let Some(ctor_expr) = &entry.approved_constructor_expr {
                validate_rust_constructor_expr(ctor_expr).map_err(|error| {
                    ProfileBuildError::InvalidOptInManifest(format!(
                        "invalid approved_constructor_expr for module `{}`: {error}",
                        entry.module_id
                    ))
                })?;
            }
            if !seen.insert((entry.module_id.clone(), entry.crate_name.clone())) {
                return Err(ProfileBuildError::InvalidOptInManifest(format!(
                    "duplicate approval entry for (`{}`, `{}`)",
                    entry.module_id, entry.crate_name
                )));
            }
        }
        Ok(())
    }

    /// Look up an exact approval entry for `(profile_name, module_id, crate_name)`.
    fn find_approval(
        &self,
        profile_name: &str,
        module_id: &str,
        crate_name: &str,
    ) -> Option<&TcbApprovalEntry> {
        if self.profile_name != profile_name {
            return None;
        }
        self.approved_modules.iter().find(|entry| {
            entry.profile_name.as_deref().unwrap_or(&self.profile_name) == profile_name
                && entry.module_id == module_id
                && entry.crate_name == crate_name
        })
    }
}

/// Verified TCB evaluation outcome for a single `TrustedStatic` module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedStaticModule {
    pub audit: CrateTcbAudit,
    pub approval: TcbApprovalEntry,
}

/// Enforce RFC-0001 v5 §4.3 & §7 Phase 3 fail-closed TCB opt-in and compile-time boundary gates
/// for a `TrustedStatic` [`ProfileModuleSpec`].
pub fn verify_static_module_against_opt_in(
    profile_name: &str,
    module: &ProfileModuleSpec,
    opt_in: &TcbOptInManifest,
) -> Result<VerifiedStaticModule, ProfileBuildError> {
    debug_assert_eq!(module.transport, ProfileTransport::TrustedStatic);

    let crate_name = module.crate_name.as_deref().ok_or_else(|| {
        ProfileBuildError::InvalidProfileSpec(format!(
            "TrustedStatic module `{}` is missing `crate_name`",
            module.module_id
        ))
    })?;

    // 1. Audit source crate FIRST for untrusted store archives / non-source packages & symlinks
    //    OR check opt-in? Notice:
    //    - If someone points `TrustedStatic` at an untrusted `.tar.gz` store archive, we MUST
    //      immediately reject it as `UntrustedStorePackageCannotLinkStatically` even before opt-in!
    //    - For a real source crate directory, we require an explicit opt-in record (`MissingTcbOptIn`),
    //      and then enforce digest match + build.rs gate + proc-macro gate + unsafe gate!
    let audit = audit_crate_tcb(&module.source_path)?;

    let approval = opt_in
        .find_approval(profile_name, &module.module_id, crate_name)
        .ok_or_else(|| ProfileBuildError::MissingTcbOptIn {
            profile_name: profile_name.to_owned(),
            module_id: module.module_id.clone(),
            crate_name: crate_name.to_owned(),
        })?;

    if audit.crate_name != crate_name {
        return Err(ProfileBuildError::CrateNameMismatch {
            module_id: module.module_id.clone(),
            expected: crate_name.to_owned(),
            actual: audit.crate_name,
        });
    }

    // 2. Verify canonical Merkle SHA-256 against both `oms-profile.toml` and `tcb-opt-in.toml`.
    if audit.tree_sha256 != approval.approved_tree_sha256 {
        return Err(ProfileBuildError::TcbDigestMismatch {
            module_id: module.module_id.clone(),
            crate_name: crate_name.to_owned(),
            expected_sha256: approval.approved_tree_sha256.clone(),
            actual_sha256: audit.tree_sha256,
        });
    }
    if audit.tree_sha256 != module.expected_tree_sha256 {
        return Err(ProfileBuildError::TcbDigestMismatch {
            module_id: module.module_id.clone(),
            crate_name: crate_name.to_owned(),
            expected_sha256: module.expected_tree_sha256.clone(),
            actual_sha256: audit.tree_sha256,
        });
    }

    // 3. Enforce compile-time `build.rs` boundary gate.
    if audit.has_build_rs {
        if !approval.allow_build_script {
            return Err(ProfileBuildError::UnapprovedBuildScript {
                module_id: module.module_id.clone(),
                crate_name: crate_name.to_owned(),
                reason: format!(
                    "crate contains build script (`{}`) but `allow_build_script` is false in tcb-opt-in.toml",
                    audit.build_script_rel_path.as_deref().unwrap_or("build.rs")
                ),
            });
        }
        let Some(approved_bs_sha) = approval.build_script_sha256.as_deref() else {
            return Err(ProfileBuildError::UnapprovedBuildScript {
                module_id: module.module_id.clone(),
                crate_name: crate_name.to_owned(),
                reason: "`allow_build_script = true` requires an explicit `build_script_sha256`"
                    .to_owned(),
            });
        };
        let Some(actual_bs_sha) = audit.build_script_sha256.as_deref() else {
            return Err(ProfileBuildError::UnapprovedBuildScript {
                module_id: module.module_id.clone(),
                crate_name: crate_name.to_owned(),
                reason: "build script declared in Cargo.toml could not be hashed on disk"
                    .to_owned(),
            });
        };
        if approved_bs_sha != actual_bs_sha {
            return Err(ProfileBuildError::UnapprovedBuildScript {
                module_id: module.module_id.clone(),
                crate_name: crate_name.to_owned(),
                reason: format!(
                    "build_script_sha256 mismatch: approved {approved_bs_sha}, computed {actual_bs_sha}"
                ),
            });
        }
    }

    // 4. Enforce compile-time `proc-macro` boundary gate.
    if audit.is_proc_macro && !approval.allow_proc_macro {
        return Err(ProfileBuildError::UnapprovedProcMacro {
            module_id: module.module_id.clone(),
            crate_name: crate_name.to_owned(),
        });
    }

    // 5. Enforce `#![forbid(unsafe_code)]` / zero-`unsafe` gate unless explicitly opted in.
    if !audit.is_strictly_safe_rust() && !approval.allow_unsafe_in_tcb {
        let mut reasons = Vec::new();
        if !audit.forbids_unsafe {
            reasons.push("missing crate-root `#![forbid(unsafe_code)]`");
        }
        if audit.allows_unsafe_attr {
            reasons.push("contains `allow(unsafe_code)` / `expect(unsafe_code)` attribute");
        }
        if audit.has_unsafe_token {
            reasons.push("contains `unsafe` code block/declaration");
        }
        return Err(ProfileBuildError::UnapprovedUnsafeCode {
            module_id: module.module_id.clone(),
            crate_name: crate_name.to_owned(),
            reason: format!(
                "{} (`allow_unsafe_in_tcb = true` is not set)",
                reasons.join("; ")
            ),
        });
    }

    // 6. Enforce strict grammar and explicit TCB opt-in approval for `rust_constructor_expr`.
    if let Some(expr) = &module.rust_constructor_expr {
        validate_rust_constructor_expr(expr)?;
        if expr_contains_unsafe(expr) {
            return Err(ProfileBuildError::UnapprovedUnsafeCode {
                module_id: module.module_id.clone(),
                crate_name: crate_name.to_owned(),
                reason: "`rust_constructor_expr` must not contain `unsafe` tokens (generated binary enforces `#![forbid(unsafe_code)]`)".to_owned(),
            });
        }
        match approval.approved_constructor_expr.as_deref() {
            Some(approved) if approved == expr.as_str() => {}
            Some(approved) => {
                return Err(ProfileBuildError::UnapprovedConstructorExpr {
                    module_id: module.module_id.clone(),
                    crate_name: crate_name.to_owned(),
                    reason: format!(
                        "profile requested `{expr}` but tcb-opt-in.toml approved `{approved}`"
                    ),
                });
            }
            None => {
                return Err(ProfileBuildError::UnapprovedConstructorExpr {
                    module_id: module.module_id.clone(),
                    crate_name: crate_name.to_owned(),
                    reason: format!(
                        "profile requested `{expr}` but `approved_constructor_expr` is missing in tcb-opt-in.toml"
                    ),
                });
            }
        }
    }

    Ok(VerifiedStaticModule {
        audit,
        approval: approval.clone(),
    })
}
