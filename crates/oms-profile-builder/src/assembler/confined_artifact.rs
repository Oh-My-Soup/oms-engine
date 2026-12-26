//! Checks of a confined module artifact before it is bundled.

use std::fs;

use crate::{
    error::ProfileBuildError,
    spec::{ProfileModuleSpec, ProfileTransport},
    tcb_audit::sha256_hex,
};

/// WebAssembly binary magic prefix (`\0asm`).
const WASM_MAGIC: &[u8; 4] = b"\0asm";

pub(super) fn validate_confined_artifact(
    module: &ProfileModuleSpec,
) -> Result<(String, Vec<u8>, String), ProfileBuildError> {
    let inspect_path: std::path::PathBuf = module.source_path.components().collect();
    let meta = match fs::symlink_metadata(&inspect_path) {
        Ok(meta) => meta,
        Err(error) => return Err(ProfileBuildError::io(&module.source_path, error)),
    };
    if meta.file_type().is_symlink() || fs::read_link(&inspect_path).is_ok() {
        return Err(ProfileBuildError::SymlinkRejected {
            path: module.source_path.clone(),
        });
    }
    if !meta.is_file() {
        return Err(ProfileBuildError::InvalidConfinedArtifact {
            module_id: module.module_id.clone(),
            reason: format!(
                "`{}` must be a regular artifact file, not a directory",
                module.source_path.display()
            ),
        });
    }

    let file_name = module
        .source_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| ProfileBuildError::InvalidConfinedArtifact {
            module_id: module.module_id.clone(),
            reason: "artifact path lacks a valid UTF-8 filename".to_owned(),
        })?
        .to_owned();

    if file_name.is_empty()
        || file_name == "."
        || file_name == ".."
        || file_name.contains('/')
        || file_name.contains('\\')
        || file_name.bytes().any(|byte| byte == 0)
    {
        return Err(ProfileBuildError::InvalidConfinedArtifact {
            module_id: module.module_id.clone(),
            reason: format!("unsafe artifact filename `{file_name}`"),
        });
    }

    let bytes = fs::read(&module.source_path)
        .map_err(|error| ProfileBuildError::io(&module.source_path, error))?;
    if bytes.is_empty() {
        return Err(ProfileBuildError::InvalidConfinedArtifact {
            module_id: module.module_id.clone(),
            reason: "confined artifact file must not be empty".to_owned(),
        });
    }

    let actual_sha256 = sha256_hex(&bytes);
    if actual_sha256 != module.expected_tree_sha256 {
        return Err(ProfileBuildError::ConfinedArtifactDigestMismatch {
            module_id: module.module_id.clone(),
            expected_sha256: module.expected_tree_sha256.clone(),
            actual_sha256,
        });
    }

    if module.transport == ProfileTransport::ConfinedComponent {
        #[expect(
            clippy::case_sensitive_file_extension_comparisons,
            reason = "component artifacts must use the exact lowercase `.wasm` suffix"
        )]
        if !file_name.ends_with(".wasm") {
            return Err(ProfileBuildError::InvalidConfinedArtifact {
                module_id: module.module_id.clone(),
                reason: format!(
                    "ConfinedComponent artifact `{file_name}` must have a `.wasm` extension"
                ),
            });
        }
        if bytes.len() < 8 || !bytes.starts_with(WASM_MAGIC) {
            return Err(ProfileBuildError::InvalidConfinedArtifact {
                module_id: module.module_id.clone(),
                reason: format!(
                    "ConfinedComponent artifact `{file_name}` lacks valid WebAssembly `\\0asm` binary header"
                ),
            });
        }
    }

    Ok((actual_sha256, bytes, file_name))
}
