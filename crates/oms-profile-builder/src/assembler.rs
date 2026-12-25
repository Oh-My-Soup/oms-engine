//! Deterministic single-binary static profile bundle codegen, confined artifact staging,
//! `TCB_BUILD_ATTESTATION.json` emission, and optional `cargo build` + runtime attestation
//! verification (`oms build --profile`, RFC-0001 v5 §4.3, §5.2, §7 Phase 3).

mod binary_check;
mod bundle;
mod codegen;
mod confined_artifact;
mod operational;
mod output_files;
mod toolchain;
mod transitive_tcb;

pub use bundle::{
    AssembleOptions, AssembledProfileReport, assemble_profile_bundle,
    assemble_profile_bundle_with_kind,
};
pub use operational::{
    MAX_OPERATIONAL_MANIFEST_BYTES, OPERATIONAL_MANIFEST_FILENAME,
    OPERATIONAL_MANIFEST_SCHEMA_VERSION, OperationalProfileReport, OperationalRuntimeBuildManifest,
    OperationalSlotRecord, REQUIRED_RELEASE_PANIC_STRATEGY, WORKSPACE_TCB_DIGEST_DOMAIN,
    WorkspaceCargoProfileSpec, assemble_operational_runtime_profile,
};
