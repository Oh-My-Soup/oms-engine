//! Deterministic single-binary static profile bundle codegen, confined artifact staging,
//! `TCB_BUILD_ATTESTATION.json` emission, and optional `cargo build` + runtime attestation
//! verification (`oms build --profile`, RFC-0001 v5 §4.3, §5.2, §7 Phase 3).

mod binary_check;
mod bundle;
mod codegen;
mod confined_artifact;
mod output_files;
mod toolchain;

pub use bundle::{AssembleOptions, AssembledProfileReport, assemble_profile_bundle};
