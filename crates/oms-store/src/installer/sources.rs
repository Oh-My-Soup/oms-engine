//! Installs from a local store, a remote TUF repository or an OCI registry.

use oms_contracts::{ArtifactDigest, ExecutionContextScope, PolicyEpoch};
use oms_platform_fs_safe::ConfinedRoot;

use super::{
    layout::StoreManager, publication::enforce_store_trust_and_transport, records::InstalledModule,
};
use crate::{
    archive_limits::{MAX_ARCHIVE_BYTES, extract_limits},
    error::StoreError,
    oci::{OciArtifactRef, OciAuthAnchor, OciStoreClient},
    trust::{
        SignedTargetEntry, StoreConfig, TrustedStoreRoot, current_target_triple, find_pinned_target,
    },
    tuf::{
        TufRemoteClient, TufRemoteStoreConfig, TufStateStore, VerifiedTufTargetArtifact,
        validate_archive_with_kernel,
    },
};

impl StoreManager {
    /// Phase 2 Transactional Confined Installation from an HTTP(S) or offline TUF remote store
    /// backed by `oms_store_kernel::TufVerifierState`, `oms_store_kernel::ArchiveBudget`, and
    /// [`TufStateStore`] (RFC-0001 v5 §3.2, §5.1–§5.3, R20–R22, B5).
    ///
    /// The expiry of TUF metadata (`now < expires_at`) is evaluated at `now_unix_secs`.
    #[expect(
        clippy::too_many_arguments,
        reason = "public signature used by other crates; each argument is a separate install input"
    )]
    pub async fn install_from_tuf_remote_at(
        &self,
        config: &TufRemoteStoreConfig,
        tuf_state: &TufStateStore,
        module_id: &str,
        version: Option<&str>,
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
        allow_ungranted_install_without_activation: bool,
        now_unix_secs: u64,
    ) -> Result<InstalledModule, StoreError> {
        let host_target = current_target_triple();
        let client = TufRemoteClient::new(config.clone(), tuf_state.clone())?;
        let verified_artifact = client
            .fetch_and_verify_target_at(module_id, version, &host_target, now_unix_secs)
            .await?;
        self.install_verified_tuf_artifact(
            verified_artifact,
            context,
            policy_epoch,
            allow_ungranted_install_without_activation,
        )
        .await
    }

    /// Install and activate the exact previously resolved [`SignedTargetEntry`] from a TUF remote
    /// store, refusing any TOCTOU substitution of target triple, digest, or capabilities.
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors install_from_tuf_remote_at with an exact pinned target"
    )]
    pub(crate) async fn install_pinned_tuf_target_at(
        &self,
        config: &TufRemoteStoreConfig,
        tuf_state: &TufStateStore,
        expected_target: &SignedTargetEntry,
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
        allow_ungranted_install_without_activation: bool,
        now_unix_secs: u64,
    ) -> Result<InstalledModule, StoreError> {
        let client = TufRemoteClient::new(config.clone(), tuf_state.clone())?;
        let verified_artifact = client
            .fetch_and_verify_pinned_target_at(expected_target, now_unix_secs)
            .await?;
        self.install_verified_tuf_artifact(
            verified_artifact,
            context,
            policy_epoch,
            allow_ungranted_install_without_activation,
        )
        .await
    }

    async fn install_verified_tuf_artifact(
        &self,
        verified_artifact: VerifiedTufTargetArtifact,
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
        allow_ungranted_install_without_activation: bool,
    ) -> Result<InstalledModule, StoreError> {
        let target = verified_artifact.target;

        // ── Step 2: Trust-class & transport admission check ──
        enforce_store_trust_and_transport(target.trust_class, target.transport)?;

        // ── Step 3: Evaluate context-bound local Host Grant Store (R21, B5) ──
        let identity = target.module_identity();
        let (grant_check, should_activate) = self.evaluate_context_grant_for_install(
            &identity,
            &target.requested_capabilities,
            context,
            policy_epoch,
            allow_ungranted_install_without_activation,
        )?;

        // ── Steps 5–8: Confined extraction + manifest verify + confined handshake + atomic activation ──
        self.install_verified_target_archive(
            target,
            &verified_artifact.archive_bytes,
            context,
            policy_epoch,
            grant_check,
            should_activate,
        )
        .await
    }

    /// Phase 3 Transactional Confined Installation from a digest-pinned & attested OCI Registry v2
    /// (`oci://<host[:port]>/<namespace>/<repo>@sha256:<64-hex>`)
    /// (RFC-0001 v5 §5.1–§5.3, §7 Phase 3, R20–R22, B5).
    pub async fn install_from_oci(
        &self,
        oci_uri: &str,
        auth_anchor: &OciAuthAnchor,
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
        allow_ungranted_install_without_activation: bool,
    ) -> Result<InstalledModule, StoreError> {
        self.install_from_oci_with_client(
            &OciStoreClient::new(),
            oci_uri,
            auth_anchor,
            context,
            policy_epoch,
            allow_ungranted_install_without_activation,
        )
        .await
    }

    /// Same as [`Self::install_from_oci`], using an explicitly configured [`OciStoreClient`].
    pub async fn install_from_oci_with_client(
        &self,
        client: &OciStoreClient,
        oci_uri: &str,
        auth_anchor: &OciAuthAnchor,
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
        allow_ungranted_install_without_activation: bool,
    ) -> Result<InstalledModule, StoreError> {
        // Step 1: Reject mutable OCI tags immediately and authenticate the trust anchor.
        let oci_ref = OciArtifactRef::parse(oci_uri)?;
        let pre_target = auth_anchor.verify_for_ref(&oci_ref)?;
        enforce_store_trust_and_transport(pre_target.trust_class, pre_target.transport)?;

        // Step 2: Fetch & cryptographically verify OCI manifest + layer blob + kernel ArchiveBudget
        // BEFORE extraction!
        let host_target = current_target_triple();
        let verified_oci = client
            .fetch_and_verify(oci_uri, auth_anchor, &host_target)
            .await?;
        let target = verified_oci.target;
        enforce_store_trust_and_transport(target.trust_class, target.transport)?;

        // Step 3: Enforce context-bound local HostGrantStore check (R21, B5).
        let identity = target.module_identity();
        let (grant_check, should_activate) = self.evaluate_context_grant_for_install(
            &identity,
            &target.requested_capabilities,
            context,
            policy_epoch,
            allow_ungranted_install_without_activation,
        )?;

        // Steps 5–8: Confined extraction + manifest verify + confined handshake / component verify + atomic activation.
        self.install_verified_target_archive(
            target,
            &verified_oci.archive_bytes,
            context,
            policy_epoch,
            grant_check,
            should_activate,
        )
        .await
    }

    /// Install a module from a [`StoreConfig`], enforcing Phase 1 policy (`R20`) first so
    /// any [`crate::trust::StoreKind::RemoteTuf`] or remote URL fails closed with
    /// [`StoreError::RemoteMutableStoreDisabledUntilTuf`].
    pub async fn install_from_store_config(
        &self,
        config: &StoreConfig,
        module_id: &str,
        version: Option<&str>,
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
        allow_ungranted_install_without_activation: bool,
    ) -> Result<InstalledModule, StoreError> {
        let root = config.admit_phase1()?;
        self.install_from_local_store(
            &root,
            module_id,
            version,
            context,
            policy_epoch,
            allow_ungranted_install_without_activation,
        )
        .await
    }

    /// Transactional confined installation from an independently configured local signed store
    /// (RFC-0001 §5.3, R18, R20–R22, B5, Scenarios 13 & 14).
    pub async fn install_from_local_store(
        &self,
        root: &TrustedStoreRoot,
        module_id: &str,
        version: Option<&str>,
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
        allow_ungranted_install_without_activation: bool,
    ) -> Result<InstalledModule, StoreError> {
        // ── Step 1: Authenticate `store-index.json` via detached Ed25519 `store-index.sig` ──
        let verified_index = root.load_verified_index()?;

        // ── Step 2: Resolve exact target for `(module_id, version, host_target_triple)` ──
        let host_target = current_target_triple();
        let target = verified_index
            .index
            .resolve_target(module_id, version, &host_target)?
            .clone();

        self.install_selected_local_target(
            root,
            target,
            context,
            policy_epoch,
            allow_ungranted_install_without_activation,
        )
        .await
    }

    /// Install and activate the exact previously resolved [`SignedTargetEntry`] from a local
    /// signed store, refusing any TOCTOU substitution of target triple, digest, or capabilities.
    pub(crate) async fn install_pinned_local_target(
        &self,
        root: &TrustedStoreRoot,
        expected_target: &SignedTargetEntry,
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
        allow_ungranted_install_without_activation: bool,
    ) -> Result<InstalledModule, StoreError> {
        let verified_index = root.load_verified_index()?;
        let target = find_pinned_target(&verified_index.index.targets, expected_target)?.clone();
        self.install_selected_local_target(
            root,
            target,
            context,
            policy_epoch,
            allow_ungranted_install_without_activation,
        )
        .await
    }

    async fn install_selected_local_target(
        &self,
        root: &TrustedStoreRoot,
        target: SignedTargetEntry,
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
        allow_ungranted_install_without_activation: bool,
    ) -> Result<InstalledModule, StoreError> {
        enforce_store_trust_and_transport(target.trust_class, target.transport)?;

        let identity = target.module_identity();

        // ── Step 3: Evaluate context-bound local Host Grant Store (R21, B5, Scenario 14) ──
        let (grant_check, should_activate) = self.evaluate_context_grant_for_install(
            &identity,
            &target.requested_capabilities,
            context,
            policy_epoch,
            allow_ungranted_install_without_activation,
        )?;

        // ── Step 4: Read `.tar.gz` via ConfinedRoot & verify SHA-256 BEFORE extraction ──
        let confined_store = ConfinedRoot::open(&root.root_path)?;
        let archive_read = confined_store
            .read_file_bounded(target.archive_rel_path.as_str(), MAX_ARCHIVE_BYTES)?;
        if archive_read.truncated {
            return Err(StoreError::InvalidStoreIndex(format!(
                "artifact '{}' exceeds maximum allowed archive size of {MAX_ARCHIVE_BYTES} bytes",
                target.archive_rel_path
            )));
        }

        let actual_digest = ArtifactDigest::sha256_of(&archive_read.bytes);
        if actual_digest != target.artifact_digest {
            return Err(StoreError::DigestMismatch {
                subject: format!(
                    "archive '{}' for module '{}'",
                    target.archive_rel_path, target.module_id
                ),
                expected: target.artifact_digest.as_hex().to_owned(),
                actual: actual_digest.as_hex().to_owned(),
            });
        }
        validate_archive_with_kernel(&archive_read.bytes, &extract_limits())?;

        self.install_verified_target_archive(
            target,
            &archive_read.bytes,
            context,
            policy_epoch,
            grant_check,
            should_activate,
        )
        .await
    }
}
