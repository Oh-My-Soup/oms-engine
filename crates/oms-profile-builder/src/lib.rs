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

pub use assembler::{assemble_profile_bundle, AssembleOptions, AssembledProfileReport};
pub use attestation::{
    canonical_json_bytes, AttestationSignature, BundledConfinedArtifactRecord,
    StaticTcbCrateRecord, TcbBuildAttestation, TcbBuildAttestationPayload,
    ATTESTATION_SCHEMA_VERSION, ATTESTATION_SIGNING_DOMAIN,
};
pub use error::ProfileBuildError;
pub use opt_in::{
    verify_static_module_against_opt_in, TcbApprovalEntry, TcbOptInManifest, VerifiedStaticModule,
    TCB_OPT_IN_SCHEMA_VERSION,
};
pub use spec::{
    ProfileKind, ProfileModuleSpec, ProfileSlotKind, ProfileSpec, ProfileTransport,
    RegistrationAdapterKind, MAX_PROFILE_NAME_LEN, PROFILE_KIND_LINKAGE_PROBE_ATTESTATION,
    PROFILE_SCHEMA_VERSION,
};
pub use tcb_audit::{
    audit_crate_tcb, compute_crate_tcb_digest, read_regular_file_sha256, sha256_hex, CrateTcbAudit,
};
