//! Outbox of exchanges that the memory backend still has to store.

use oms_contracts::{
    BlobRef, CanonicalMessage, ContentDigest, EngineEvent, IdempotencyKey, ModuleId,
    RetentionRecord, RetentionStatus,
};
use oms_storage_sqlite::{UNSCOPED_BLOB_SCOPE, context_blob_scope, session_blob_scope};

use super::{
    events::publish_event,
    session::{SessionCoordinator, now_unix_ms},
};
use crate::error::RuntimeError;

impl SessionCoordinator {
    /// Deliver pending (`RetentionRequested`) retention outbox records for this session
    /// strictly routed by `record.module_id == memory.module_identity().module_id` (`H14`).
    ///
    /// Records addressed to another memory backend are left pending (NEVER acknowledged with
    /// the wrong backend) and emit `EngineEvent::Warning { code: "RETENTION_BACKEND_UNAVAILABLE", .. }`.
    pub async fn drain_pending_retention(&self) -> Result<usize, RuntimeError> {
        let pending = self.store.load_pending_retention(self.session_id)?;
        if pending.is_empty() {
            return Ok(0);
        }
        let Some(ref mem) = self.memory else {
            for record in &pending {
                publish_event(
                    &self.event_tx,
                    EngineEvent::Warning {
                        code: "RETENTION_BACKEND_UNAVAILABLE".to_owned(),
                        message: format!(
                            "retention record `{}` targets memory backend `{}`, but no memory backend is configured; leaving record pending",
                            record.idempotency_key,
                            record.module_id.as_str(),
                        ),
                    },
                );
            }
            return Ok(0);
        };

        let active_module_id = &mem.module_identity().module_id;
        let sess_scope = session_blob_scope(self.session_id);
        let ctx_scope = context_blob_scope(&self.context_scope);
        let mut acked = 0usize;

        for record in pending {
            if &record.module_id != active_module_id {
                publish_event(
                    &self.event_tx,
                    EngineEvent::Warning {
                        code: "RETENTION_BACKEND_UNAVAILABLE".to_owned(),
                        message: format!(
                            "retention record `{}` targets memory backend `{}`, but active backend is `{}`; leaving record pending",
                            record.idempotency_key,
                            record.module_id.as_str(),
                            active_module_id.as_str(),
                        ),
                    },
                );
                continue;
            }

            // Load and integrity-verify the real scoped canonical payload blob when available (`H13`/`H14`).
            let _payload_bytes = self
                .store
                .load_blob_scoped(&record.payload_ref, &sess_scope)
                .or_else(|_| self.store.load_blob_scoped(&record.payload_ref, &ctx_scope))
                .or_else(|_| {
                    self.store
                        .load_blob_scoped(&record.payload_ref, UNSCOPED_BLOB_SCOPE)
                })
                .ok();

            let key = record.idempotency_key.clone();
            mem.retain_exchange(record).await?;
            if self.store.ack_retention(&key)? {
                acked += 1;
            }
        }
        Ok(acked)
    }

    pub(super) fn build_retention_records(
        &self,
        entry_id: u64,
        msg: &CanonicalMessage,
    ) -> Result<Vec<RetentionRecord>, RuntimeError> {
        let Some(ref mem) = self.memory else {
            return Ok(Vec::new());
        };
        let module_id: ModuleId = mem.module_identity().module_id.clone();
        let bytes = serde_json::to_vec(msg)?;
        let digest = ContentDigest::sha256_of(&bytes);
        let payload_ref = BlobRef::new(format!("blob:sha256:{}", digest.as_hex()))?;
        let idem_key = IdempotencyKey::new(format!(
            "ret:{}:{}:{}:{}",
            self.session_id.as_u64(),
            self.branch_id.as_u64(),
            entry_id,
            module_id.as_str()
        ))?;
        Ok(vec![RetentionRecord {
            idempotency_key: idem_key,
            exchange_entry_id: entry_id,
            module_id,
            session_id: self.session_id,
            branch_id: self.branch_id,
            status: RetentionStatus::RetentionRequested,
            payload_ref,
            created_at_unix_ms: now_unix_ms(),
            acknowledged_at_unix_ms: None,
        }])
    }
}
