//! Typed fail-closed errors for OMS v2 static profile auditing and bundle assembly
//! (RFC-0001 v5 §4.3, §5.2, §7 Phase 3).

use std::path::PathBuf;
use thiserror::Error;

/// Fail-closed error taxonomy for `oms-profile-builder` (`oms build --profile`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProfileBuildError {
    /// Invalid `oms-profile.toml` specification.
    #[error("invalid profile specification: {0}")]
    InvalidProfileSpec(String),

    /// Invalid `tcb-opt-in.toml` operator approval manifest.
    #[error("invalid TCB opt-in manifest: {0}")]
    InvalidOptInManifest(String),

    /// TOML deserialization or serialization error.
    #[error("TOML error: {0}")]
    TomlError(String),

    /// JSON serialization or deserialization error.
    #[error("JSON error: {0}")]
    JsonError(String),

    /// Symlinks are strictly forbidden inside TCB source trees and bundled artifacts.
    #[error("symlink rejected inside TCB boundary: {}", path.display())]
    SymlinkRejected { path: PathBuf },

    /// Untrusted store archive or non-source package attempted to link as `TrustedStatic` (§4.3).
    #[error(
        "untrusted store package or non-source artifact cannot link statically (`{}`): {reason}",
        path.display()
    )]
    UntrustedStorePackageCannotLinkStatically { path: PathBuf, reason: String },

    /// `TrustedStatic` module lacks an explicit operator approval record in `tcb-opt-in.toml`.
    #[error(
        "missing mandatory TCB opt-in record for profile `{profile_name}`, module `{module_id}`, crate `{crate_name}`"
    )]
    MissingTcbOptIn {
        profile_name: String,
        module_id: String,
        crate_name: String,
    },

    /// `Cargo.toml` `[package].name` did not match the declared `crate_name`.
    #[error(
        "crate name mismatch for module `{module_id}`: expected `{expected}`, found `{actual}`"
    )]
    CrateNameMismatch {
        module_id: String,
        expected: String,
        actual: String,
    },

    /// Reproducible source-tree Merkle SHA-256 did not match expected or approved TCB digest.
    #[error(
        "TCB source-tree Merkle SHA-256 mismatch for module `{module_id}` (`{crate_name}`): expected {expected_sha256}, computed {actual_sha256}"
    )]
    TcbDigestMismatch {
        module_id: String,
        crate_name: String,
        expected_sha256: String,
        actual_sha256: String,
    },

    /// Crate contains a `build.rs` or custom `[package].build` script without explicit approval and matching SHA-256.
    #[error(
        "unapproved compile-time build script in TCB crate `{crate_name}` (module `{module_id}`): {reason}"
    )]
    UnapprovedBuildScript {
        module_id: String,
        crate_name: String,
        reason: String,
    },

    /// Crate declares `proc-macro = true` without explicit operator approval.
    #[error(
        "unapproved compile-time proc-macro crate `{crate_name}` (module `{module_id}`): proc-macros execute inside rustc and require explicit TCB approval"
    )]
    UnapprovedProcMacro {
        module_id: String,
        crate_name: String,
    },

    /// Crate lacks `#![forbid(unsafe_code)]`, enables `allow(unsafe_code)`, or contains `unsafe` code without `allow_unsafe_in_tcb = true`.
    #[error(
        "unapproved unsafe code boundary in TCB crate `{crate_name}` (module `{module_id}`): {reason}"
    )]
    UnapprovedUnsafeCode {
        module_id: String,
        crate_name: String,
        reason: String,
    },

    /// `rust_constructor_expr` is missing from or does not match `tcb-opt-in.toml` approval.
    #[error(
        "unapproved or mismatched rust_constructor_expr in TCB crate `{crate_name}` (module `{module_id}`): {reason}"
    )]
    UnapprovedConstructorExpr {
        module_id: String,
        crate_name: String,
        reason: String,
    },

    /// Bundled `ConfinedComponent` or `ConfinedNative` artifact failed validation.
    #[error("invalid confined artifact for module `{module_id}`: {reason}")]
    InvalidConfinedArtifact { module_id: String, reason: String },

    /// Bundled `ConfinedComponent` or `ConfinedNative` artifact SHA-256 mismatch.
    #[error(
        "confined artifact SHA-256 mismatch for module `{module_id}`: expected {expected_sha256}, computed {actual_sha256}"
    )]
    ConfinedArtifactDigestMismatch {
        module_id: String,
        expected_sha256: String,
        actual_sha256: String,
    },

    /// `TCB_BUILD_ATTESTATION.json` integrity self-digest or Ed25519 signature verification failed.
    #[error("TCB build attestation verification failed: {0}")]
    AttestationVerificationFailed(String),

    /// Invoking `cargo build` or `rustc` on the assembled single-binary crate failed.
    #[error(
        "profile binary compilation failed (`{command}`, exit={exit_code:?}): {stderr}"
    )]
    CompilationFailed {
        command: String,
        exit_code: Option<i32>,
        stderr: String,
    },

    /// Assembled single binary failed post-build `--print-attestation` or `--list-modules` smoke verification.
    #[error("compiled profile binary verification failed on `{flag}`: {reason}")]
    BinaryVerificationFailed { flag: String, reason: String },

    /// Filesystem I/O failure with path context.
    #[error("I/O error at `{}`: {reason}", path.display())]
    Io { path: PathBuf, reason: String },
}

impl ProfileBuildError {
    /// Construct a path-contextualized [`ProfileBuildError::Io`] from a [`std::io::Error`].
    pub fn io(path: impl Into<PathBuf>, err: impl std::fmt::Display) -> Self {
        Self::Io {
            path: path.into(),
            reason: err.to_string(),
        }
    }
}
