//! Extracts, checks and publishes a verified target archive as a generation.

use std::{
    fs,
    sync::atomic::{AtomicU64, Ordering},
};

use oms_contracts::{
    CapabilitySpec, ContentDigest, ContractSlot, ExecutionContextScope, ModuleIdentity,
    ModuleManifest, ModuleTransport, PolicyEpoch, TrustClass,
};
use oms_platform_fs_safe::{ConfinedRoot, EntryKind, extract_tar_gz_confined};
use oms_platform_user::rename;

use super::{
    component_check::discover_component_tools,
    executable_check::is_executable,
    integrity::{hash_confined_tree, verify_generation_integrity},
    layout::StoreManager,
    records::{GenerationReceipt, InstalledModule},
    staging::StagingGuard,
};
use crate::{
    clock::now_unix_secs,
    durable_files::{
        atomic_write_file, ensure_trusted_dir, make_dir_readonly, make_tree_readonly, sync_dir,
        sync_tree,
    },
    error::StoreError,
    grants::{GrantCheck, execution_context_key, tools_exceeding_capabilities},
    trust::{SignedTargetEntry, collect_manifest_capabilities},
};

/// Maximum accepted size of `oms-module.toml` inside an extracted archive (256 KiB).
const MAX_MANIFEST_BYTES: usize = 256 * 1024;

static STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

impl StoreManager {
    pub(super) fn evaluate_context_grant_for_install(
        &self,
        identity: &ModuleIdentity,
        requested_capabilities: &[CapabilitySpec],
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
        allow_ungranted_install_without_activation: bool,
    ) -> Result<(GrantCheck, bool), StoreError> {
        let grant_check = self.grant_store.is_authorized(
            identity,
            context,
            requested_capabilities,
            policy_epoch,
        )?;

        let should_activate = match &grant_check {
            GrantCheck::Authorized { .. } => true,
            GrantCheck::CrossContextGrantDenied {
                requested_context,
                granted_contexts,
            } => {
                if !allow_ungranted_install_without_activation {
                    return Err(StoreError::CrossContextGrantDenied {
                        module_id: identity.module_id.as_str().to_owned(),
                        requested_context: execution_context_key(requested_context),
                        granted_contexts: granted_contexts
                            .iter()
                            .map(execution_context_key)
                            .collect(),
                    });
                }
                false
            }
            GrantCheck::Denied { reason, .. } => {
                if !allow_ungranted_install_without_activation {
                    return Err(StoreError::GrantDenied {
                        module_id: identity.module_id.as_str().to_owned(),
                        reason: reason.clone(),
                    });
                }
                false
            }
        };

        Ok((grant_check, should_activate))
    }

    pub(super) async fn install_verified_target_archive(
        &self,
        target: SignedTargetEntry,
        archive_bytes: &[u8],
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
        grant_check: GrantCheck,
        should_activate: bool,
    ) -> Result<InstalledModule, StoreError> {
        let identity = target.module_identity();

        // ── Step 5: Extract into isolated staging directory via `oms-platform-fs-safe` ──
        ensure_trusted_dir(&self.data_root)?;
        ensure_trusted_dir(&self.staging_dir())?;
        ensure_trusted_dir(&self.generations_dir())?;
        ensure_trusted_dir(&self.manifests_dir())?;
        // Held until the generation is published, so that no other process collects the staging
        // directory in the meantime.
        let _staging_lock = self.begin_staging()?;

        let stage_id = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let stage_dir = self
            .staging_dir()
            .join(format!("stage-{}-{stage_id}", std::process::id()));
        let mut stage_guard = StagingGuard::new(stage_dir.clone());

        let _extract_report =
            extract_tar_gz_confined(archive_bytes, &stage_dir, self.extract_limits.clone())?;

        // ── Step 6: Validate staged `oms-module.toml`, manifest SHA-256, & entrypoint ──
        let confined_stage = ConfinedRoot::open(&stage_dir)?;
        let manifest_read =
            confined_stage.read_file_bounded("oms-module.toml", MAX_MANIFEST_BYTES)?;
        if manifest_read.truncated {
            return Err(StoreError::InvalidStoreIndex(format!(
                "staged oms-module.toml exceeds {MAX_MANIFEST_BYTES} bytes"
            )));
        }

        let actual_manifest_sha256 = ContentDigest::sha256_of(&manifest_read.bytes);
        if actual_manifest_sha256 != target.manifest_sha256 {
            return Err(StoreError::DigestMismatch {
                subject: format!("oms-module.toml for module '{}'", target.module_id),
                expected: target.manifest_sha256.as_hex().to_owned(),
                actual: actual_manifest_sha256.as_hex().to_owned(),
            });
        }

        let manifest_str = std::str::from_utf8(&manifest_read.bytes).map_err(|_| {
            StoreError::InvalidStoreIndex("staged oms-module.toml is not valid UTF-8".to_owned())
        })?;
        let manifest = ModuleManifest::from_toml_str(manifest_str)?;
        validate_manifest_against_target(&manifest, &target)?;

        // Verify entrypoint exists cleanly as a regular non-symlink file inside staging.
        let entry_stat = confined_stage.stat_entry(target.entrypoint_rel_path.as_str())?;
        if entry_stat.kind != EntryKind::File {
            return Err(StoreError::InvalidStoreIndex(format!(
                "entrypoint '{}' is not a regular file (found {:?})",
                target.entrypoint_rel_path, entry_stat.kind
            )));
        }
        let staged_entrypoint_path = stage_dir.join(target.entrypoint_rel_path.as_str());
        let entry_fs_meta = fs::symlink_metadata(&staged_entrypoint_path).map_err(|error| {
            StoreError::io(
                format!(
                    "lstat staged entrypoint '{}'",
                    staged_entrypoint_path.display()
                ),
                error,
            )
        })?;
        if entry_fs_meta.file_type().is_symlink() {
            return Err(StoreError::InvalidStoreIndex(format!(
                "staged entrypoint '{}' must not be a symlink",
                target.entrypoint_rel_path
            )));
        }
        if target.trust_class == TrustClass::ConfinedNative
            && !is_executable(
                &staged_entrypoint_path,
                &entry_fs_meta,
                &target.target_triple,
            )
            .map_err(|error| {
                StoreError::io(
                    format!("read '{}'", staged_entrypoint_path.display()),
                    error,
                )
            })?
        {
            return Err(StoreError::InvalidStoreIndex(format!(
                "staged ConfinedNative entrypoint '{}' must be an executable regular file",
                target.entrypoint_rel_path
            )));
        }

        // Hash every extracted file in staging so post-install verification can detect ANY tamper.
        let file_hashes = hash_confined_tree(&confined_stage)?;
        // Windows does not rename a directory that is open.
        drop(confined_stage);

        // ── Step 7: Confined zero-capability handshake smoke-test (ConfinedNative), or compile the component and list its tools ──
        let discovered_tools = if target.trust_class == TrustClass::ConfinedNative {
            self.run_confined_handshake_smoke_test(&staged_entrypoint_path, &target)
                .await?
        } else {
            discover_component_tools(&staged_entrypoint_path, &target).await?
        };
        let allowed_capabilities = match &grant_check {
            GrantCheck::Authorized { grant } => &grant.capabilities,
            GrantCheck::CrossContextGrantDenied { .. } | GrantCheck::Denied { .. } => {
                &target.requested_capabilities
            }
        };
        tools_exceeding_capabilities(&discovered_tools, allowed_capabilities)?;

        // ── Step 8: Publish immutable content-addressed generation + receipt + lockfile + pointer ──
        let receipt = GenerationReceipt {
            identity: identity.clone(),
            target: target.clone(),
            manifest,
            file_hashes,
            discovered_tools: discovered_tools.clone(),
            published_at_unix_secs: now_unix_secs(),
        };

        let generation_dir = self.generation_dir(&target.artifact_digest);
        let receipt_path = self.receipt_path(&target.artifact_digest);

        if generation_dir.exists() {
            // Content-addressed generation already published: verify its on-disk integrity
            // BEFORE trusting or reusing it!
            verify_generation_integrity(&generation_dir, &receipt)?;
            if !receipt_path.exists() {
                let receipt_bytes = serde_json::to_vec_pretty(&receipt)?;
                atomic_write_file(&receipt_path, &receipt_bytes)?;
            }
            // Staging directory is no longer needed; `stage_guard` drops and cleans it up.
        } else {
            sync_tree(&stage_dir)?;
            let receipt_bytes = serde_json::to_vec_pretty(&receipt)?;
            atomic_write_file(&receipt_path, &receipt_bytes)?;
            // Mark all children read-only prior to rename while leaving `stage_dir` itself
            // `0o700` so Linux `rename(2)` across parent directories can update `..`.
            make_tree_readonly(&stage_dir, false)?;

            match rename(&stage_dir, &generation_dir) {
                Ok(()) => {
                    stage_guard.disarm();
                    make_dir_readonly(&generation_dir).map_err(|error| {
                        StoreError::io(
                            format!("chmod generation dir 0o500 '{}'", generation_dir.display()),
                            error,
                        )
                    })?;
                    sync_dir(&self.generations_dir())?;
                }
                Err(rename_err) => {
                    // Handle concurrent publish of the exact same content-addressed digest.
                    if generation_dir.exists() {
                        verify_generation_integrity(&generation_dir, &receipt)?;
                    } else {
                        return Err(StoreError::io(
                            format!(
                                "publish immutable generation '{}' -> '{}'",
                                stage_dir.display(),
                                generation_dir.display()
                            ),
                            rename_err,
                        ));
                    }
                }
            }
        }

        // Atomically update BOTH the single authoritative activation pointer AND the active
        // context's resolution-only `oms.lock` ONLY when activating (`should_activate == true`).
        // When staging without activation (`allow_ungranted == true`, `should_activate == false`),
        // the immutable generation + receipt stay cleanly under `generations/<digest>/` and
        // `manifests/<digest>.json`, leaving any currently active generation and its lockfile
        // completely untouched!
        if should_activate {
            self.activate_generation_in_context(&receipt, context, policy_epoch)?;
        }

        let entrypoint_path = generation_dir.join(target.entrypoint_rel_path.as_str());
        Ok(InstalledModule {
            identity,
            trust_class: target.trust_class,
            generation_dir,
            entrypoint_path,
            activated: should_activate,
            grant_check,
            requested_capabilities: target.requested_capabilities,
            discovered_tools,
        })
    }
}

pub(super) fn enforce_store_trust_and_transport(
    trust_class: TrustClass,
    transport: ModuleTransport,
) -> Result<(), StoreError> {
    match trust_class {
        TrustClass::ConfinedNative => match transport {
            ModuleTransport::NativeRpcStdio => Ok(()),
            ModuleTransport::StaticRust => Err(StoreError::UnsupportedTransport {
                transport,
                reason: "store packages cannot install static_rust binaries".to_owned(),
            }),
            ModuleTransport::NativeRpcSocket => Err(StoreError::UnsupportedTransport {
                transport,
                reason: "native_rpc_socket transport is not supported for store installation"
                    .to_owned(),
            }),
            ModuleTransport::WasmComponent => Err(StoreError::UnsupportedTransport {
                transport,
                reason: "ConfinedNative modules cannot declare wasm_component transport".to_owned(),
            }),
            ModuleTransport::ServiceEndpoint => Err(StoreError::UnsupportedTransport {
                transport,
                reason: "service_endpoint is configured via trusted local config only".to_owned(),
            }),
        },
        TrustClass::ConfinedComponent => match transport {
            ModuleTransport::WasmComponent => Ok(()),
            other => Err(StoreError::UnsupportedTransport {
                transport: other,
                reason: "ConfinedComponent store packages must declare wasm_component transport"
                    .to_owned(),
            }),
        },
        TrustClass::TrustedStatic => Err(StoreError::UnsupportedTrustClass {
            trust_class,
            reason: "untrusted store packages cannot claim TrustedStatic (runtime TCB)".to_owned(),
        }),
        TrustClass::PrivilegedService => Err(StoreError::UnsupportedTrustClass {
            trust_class,
            reason: "PrivilegedService endpoints are configured via trusted local config only"
                .to_owned(),
        }),
    }
}

/// Check that this host supports the versions that the module declares. Store modules provide
/// tools, so the tool interface must fit even if another interface does.
pub(super) fn check_host_versions(manifest: &ModuleManifest) -> Result<(), StoreError> {
    manifest.check_host_compatibility()?;
    manifest.compatible_interface(ContractSlot::Tool)?;
    Ok(())
}

pub(super) fn validate_manifest_against_target(
    manifest: &ModuleManifest,
    target: &SignedTargetEntry,
) -> Result<(), StoreError> {
    check_host_versions(manifest)?;
    if manifest.module_id != target.module_id {
        return Err(StoreError::ManifestMismatch {
            field: "module_id",
            expected: target.module_id.as_str().to_owned(),
            actual: manifest.module_id.as_str().to_owned(),
        });
    }
    if manifest.publisher_id != target.publisher_id {
        return Err(StoreError::ManifestMismatch {
            field: "publisher_id",
            expected: target.publisher_id.as_str().to_owned(),
            actual: manifest.publisher_id.as_str().to_owned(),
        });
    }
    if manifest.module_package_version != target.version {
        return Err(StoreError::ManifestMismatch {
            field: "module_package_version",
            expected: target.version.to_string(),
            actual: manifest.module_package_version.to_string(),
        });
    }
    if manifest.target_triple != target.target_triple {
        return Err(StoreError::ManifestMismatch {
            field: "target_triple",
            expected: target.target_triple.as_str().to_owned(),
            actual: manifest.target_triple.as_str().to_owned(),
        });
    }
    if manifest.transport != target.transport {
        return Err(StoreError::ManifestMismatch {
            field: "transport",
            expected: format!("{:?}", target.transport),
            actual: format!("{:?}", manifest.transport),
        });
    }
    if manifest.trust_class != target.trust_class {
        return Err(StoreError::ManifestMismatch {
            field: "trust_class",
            expected: format!("{:?}", target.trust_class),
            actual: format!("{:?}", manifest.trust_class),
        });
    }
    match &manifest.entrypoint {
        Some(ep) if ep == &target.entrypoint_rel_path => {}
        other => {
            return Err(StoreError::ManifestMismatch {
                field: "entrypoint",
                expected: target.entrypoint_rel_path.as_str().to_owned(),
                actual: other
                    .as_ref()
                    .map_or_else(|| "<none>".to_owned(), |path| path.as_str().to_owned()),
            });
        }
    }

    let manifest_caps = collect_manifest_capabilities(manifest);
    for cap in &manifest_caps {
        if !target.requested_capabilities.contains(cap) {
            return Err(StoreError::ManifestMismatch {
                field: "requested_capabilities",
                expected: format!("{:?}", target.requested_capabilities),
                actual: format!("{manifest_caps:?}"),
            });
        }
    }
    for cap in &target.requested_capabilities {
        if !manifest_caps.contains(cap) {
            return Err(StoreError::ManifestMismatch {
                field: "requested_capabilities",
                expected: format!("{:?}", target.requested_capabilities),
                actual: format!("{manifest_caps:?}"),
            });
        }
    }

    Ok(())
}
