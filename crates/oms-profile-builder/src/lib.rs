//! `oms-profile-builder` — Deterministic custom single-binary static profile assembler
//! (`oms build --profile`) for OMS v2 (RFC-0001 v5 §4.3, §5.2, §7 Phase 3).
//!
//! # Security & Architectural Guarantees
//! - `#![forbid(unsafe_code)]` enforced both in `oms-profile-builder` and in every generated
//!   profile binary crate (`src/main.rs`).
//! - **Deterministic Source-Tree Merkle SHA-256 & Compile-Time Boundary Auditing**:
//!   [`compute_crate_tcb_digest`] and [`audit_crate_tcb`] compute a canonical binary Merkle
//!   SHA-256 over sorted relative source paths (`Cargo.toml`, build scripts, and
//!   `src/**/*.{rs,wit,proto}`), rejecting symlinks, untrusted store archives, unapproved
//!   `build.rs` / `proc-macro = true` compile-time execution boundaries, and unapproved `unsafe`.
//! - **Mandatory Explicit Operator TCB Opt-In**: [`assemble_profile_bundle`] refuses to link
//!   any `TrustedStatic` crate unless [`TcbOptInManifest`] (`tcb-opt-in.toml`) carries an exact
//!   matching `(profile_name, module_id, crate_name, approved_tree_sha256)` approval record.
//! - **Verifiable Build Attestations**: Emits canonical `TCB_BUILD_ATTESTATION.json` with a
//!   SHA-256 self-digest (`attestation_sha256`) and optional strict Ed25519 signature binding
//!   `rustc_version`, `verus_kernel_tree_sha256`, every static TCB crate digest, and every
//!   bundled `ConfinedComponent` / `ConfinedNative` artifact digest.

#![forbid(unsafe_code)]

pub mod assembler;
pub mod attestation;
pub mod error;
pub mod opt_in;
pub mod spec;
pub mod tcb_audit;

pub use assembler::{
    AssembleOptions, AssembledProfileReport, MAX_OPERATIONAL_MANIFEST_BYTES,
    OPERATIONAL_MANIFEST_FILENAME, OPERATIONAL_MANIFEST_SCHEMA_VERSION, OperationalProfileReport,
    OperationalRuntimeBuildManifest, OperationalSlotRecord, REQUIRED_RELEASE_PANIC_STRATEGY,
    WORKSPACE_TCB_DIGEST_DOMAIN, WorkspaceCargoProfileSpec, assemble_operational_runtime_profile,
    assemble_profile_bundle, assemble_profile_bundle_with_kind,
};
pub use attestation::{
    ATTESTATION_SCHEMA_VERSION, ATTESTATION_SIGNING_DOMAIN, AttestationSignature,
    BundledConfinedArtifactRecord, StaticTcbCrateRecord, TcbBuildAttestation,
    TcbBuildAttestationPayload, canonical_json_bytes,
};
pub use error::ProfileBuildError;
pub use opt_in::{
    TCB_OPT_IN_SCHEMA_VERSION, TcbApprovalEntry, TcbOptInManifest, VerifiedStaticModule,
    verify_static_module_against_opt_in,
};
pub use spec::{
    MAX_PROFILE_NAME_LEN, PROFILE_KIND_LINKAGE_PROBE_ATTESTATION,
    PROFILE_KIND_RUNTIME_LINKAGE_PROBE, PROFILE_SCHEMA_VERSION, ProfileBuildKind, ProfileKind,
    ProfileModuleSpec, ProfileSlotKind, ProfileSpec, ProfileTransport, RegistrationAdapterKind,
};
pub use tcb_audit::{CrateTcbAudit, audit_crate_tcb, compute_crate_tcb_digest, sha256_hex};
