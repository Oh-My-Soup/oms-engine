//! Contribution text for providers, read from the SQLite session store
//! (RFC-0001 §2.2, §4.4 Slot 2).

use oms_contracts::{InjectionReceipt, SessionId};
use oms_sdk::ContributionResolver;
use oms_security_runtime::StreamingLiteralRedactor;
use oms_storage_sqlite::SqliteSessionStore;

/// [`ContributionResolver`] that loads frozen receipts of one session and redacts them.
///
/// A receipt that is missing, erased, owned by another session or not valid UTF-8 after
/// redaction resolves to `None`.
#[derive(Debug, Clone)]
pub struct SqliteContributionResolver {
    store: SqliteSessionStore,
    session_id: SessionId,
    redactor: Option<StreamingLiteralRedactor>,
}

impl SqliteContributionResolver {
    /// Reads the receipts of `session_id`. With `None` the text is returned as it is stored.
    pub const fn new(
        store: SqliteSessionStore,
        session_id: SessionId,
        redactor: Option<StreamingLiteralRedactor>,
    ) -> Self {
        Self {
            store,
            session_id,
            redactor,
        }
    }
}

impl ContributionResolver for SqliteContributionResolver {
    fn resolve_contribution(&self, receipt: &InjectionReceipt) -> Option<String> {
        let bytes = self
            .store
            .load_receipt_content(&receipt.injection_id, self.session_id)
            .ok()?;
        // Older versions stored contributions without redacting them.
        let safe = match &self.redactor {
            Some(redactor) => redactor.redact_bytes(&bytes),
            None => bytes,
        };
        String::from_utf8(safe).ok()
    }
}

#[cfg(test)]
mod tests {
    use oms_contracts::{
        ArtifactDigest, BlobRef, BranchId, ContentDigest, DeliveryState, EngineId,
        ExecutionContextScope, LeaseEpoch, PromptRegion, SessionHeader, StorageFence,
    };
    use oms_security_runtime::ProtectedSecret;

    use super::*;

    #[test]
    fn stored_contribution_is_redacted_when_it_is_resolved() {
        let secret = "sk-old-contribution-4242";
        let session_id = SessionId::new(77);
        let branch_id = BranchId::new(1);
        let scope = ExecutionContextScope::Session {
            session_id,
            branch_id,
        };
        let store = SqliteSessionStore::open_in_memory().unwrap();
        let header = store
            .create_session(
                SessionHeader {
                    session_id,
                    active_branch_id: branch_id,
                    revision: 0,
                    lease_holder: EngineId::new(1),
                    lease_epoch: LeaseEpoch::initial(),
                    context_scope: scope.clone(),
                    schema_version: "0.1.0".parse().unwrap(),
                    created_at_unix_ms: 1,
                    updated_at_unix_ms: 1,
                },
                EngineId::new(1),
                LeaseEpoch::initial(),
            )
            .unwrap();
        let content = format!("deploy with {secret}");
        let digest = ContentDigest::sha256_of(content.as_bytes());
        let receipt = InjectionReceipt {
            injection_id: "inj:old".to_owned(),
            module_digest: ArtifactDigest::sha256_of(b"module"),
            config_digest: ContentDigest::sha256_of(b"config"),
            renderer_version: "0.1.0".parse().unwrap(),
            placement: PromptRegion::SessionStartMemory,
            ordering_key: "02:old".to_owned(),
            rendered_content_ref: BlobRef::new(format!("blob:sha256:{}", digest.as_hex())).unwrap(),
            rendered_content_digest: digest,
            visibility_scope: scope,
            delivery_state: DeliveryState::Frozen,
            delivered_at_unix_ms: None,
        };
        store
            .store_frozen_receipt(
                &StorageFence {
                    session_id,
                    branch_id,
                    writer_id: EngineId::new(1),
                    expected_rev: header.revision,
                    expected_lease_epoch: header.lease_epoch,
                },
                &receipt,
                content.as_bytes(),
            )
            .unwrap();

        let redactor = StreamingLiteralRedactor::with_default_limit(vec![ProtectedSecret::new(
            "provider_api_key",
            secret.as_bytes(),
            b"[REDACTED]".as_slice(),
        )])
        .unwrap();
        let resolver = SqliteContributionResolver::new(store, session_id, Some(redactor));
        assert_eq!(
            resolver.resolve_contribution(&receipt).as_deref(),
            Some("deploy with [REDACTED]")
        );
    }
}
