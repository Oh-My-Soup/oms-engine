//! Outbox of exchanges that the memory backend still has to store.
//!
//! Adopting an exchange enqueues its records in the same transaction. A background task of the
//! coordinator delivers them, so a slow backend does not delay the turn (RFC-0001 §4.4 Slot 2).

use std::{
    collections::HashSet,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use oms_contracts::{
    BlobRef, CanonicalMessage, ContentDigest, EngineEvent, ExecutionContextScope, IdempotencyKey,
    ModuleId, RetentionRecord, RetentionStatus, StorageFence,
};
use oms_sdk::{MemorySystem, SdkError};
use oms_security_runtime::StreamingLiteralRedactor;
use oms_storage_sqlite::{
    ScopedRetentionRecord, SqliteSessionStore, UNSCOPED_BLOB_SCOPE, context_blob_scope,
    session_blob_scope,
};
use tokio::{
    sync::{Mutex as AsyncMutex, Notify, broadcast},
    task::JoinHandle,
};

use super::{events::publish_event, session::SessionCoordinator};
use crate::error::RuntimeError;

/// Time that a backend gets to store one record.
const RETAIN_TIMEOUT: Duration = Duration::from_secs(30);
const FIRST_RETRY_DELAY: Duration = Duration::from_secs(1);
const MAX_RETRY_DELAY: Duration = Duration::from_secs(300);

const BACKEND_UNAVAILABLE: &str = "RETENTION_BACKEND_UNAVAILABLE";
const DELIVERY_FAILED: &str = "RETENTION_DELIVERY_FAILED";
const BLOB_COLLECTION_FAILED: &str = "BLOB_COLLECTION_FAILED";

/// Background task that delivers the outbox of one session. It starts with the first record and
/// ends with the coordinator. What it did not deliver stays pending for the next resume.
#[derive(Debug, Default)]
pub(super) struct RetentionWorker {
    wake: Arc<Notify>,
    /// Held during a pass over the outbox, so that two passes never deliver the same record.
    pass: Arc<AsyncMutex<()>>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl RetentionWorker {
    /// Lock that keeps deliveries of this process away while it is held.
    pub(super) fn pass_lock(&self) -> Arc<AsyncMutex<()>> {
        Arc::clone(&self.pass)
    }

    fn deliver_soon(&self, delivery: RetentionDelivery) {
        let mut task = self.task.lock().unwrap_or_else(PoisonError::into_inner);
        if task.as_ref().is_none_or(JoinHandle::is_finished) {
            *task = Some(tokio::spawn(delivery.run(Arc::clone(&self.wake))));
        }
        self.wake.notify_one();
    }
}

impl Drop for RetentionWorker {
    fn drop(&mut self) {
        let task = self
            .task
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(task) = task {
            task.abort();
        }
    }
}

/// When the outbox needs another pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NextPass {
    /// Nothing can be done before a new record arrives.
    OnWake,
    /// A record failed for a reason that can go away.
    AfterDelay,
    /// This coordinator no longer owns the session.
    Never,
}

struct PassOutcome {
    acknowledged: usize,
    next: NextPass,
}

/// Everything that a delivery needs, detached from the coordinator.
struct RetentionDelivery {
    store: SqliteSessionStore,
    memory: Arc<dyn MemorySystem>,
    fence: StorageFence,
    event_tx: broadcast::Sender<EngineEvent>,
    redactor: Option<StreamingLiteralRedactor>,
    pass: Arc<AsyncMutex<()>>,
}

impl RetentionDelivery {
    async fn run(self, wake: Arc<Notify>) {
        let mut reported = HashSet::new();
        let mut retry_delay: Option<Duration> = None;
        loop {
            match retry_delay {
                None => wake.notified().await,
                Some(delay) => {
                    tokio::select! {
                        () = wake.notified() => {}
                        () = tokio::time::sleep(delay) => {}
                    }
                }
            }
            let next = match self.deliver_pending(&mut reported).await {
                Ok(outcome) => outcome.next,
                // The outbox could not be read, for example because the database is locked.
                Err(_) => NextPass::AfterDelay,
            };
            retry_delay = match next {
                NextPass::OnWake => None,
                NextPass::AfterDelay => Some(retry_delay.map_or(FIRST_RETRY_DELAY, |delay| {
                    delay.saturating_mul(2).min(MAX_RETRY_DELAY)
                })),
                NextPass::Never => return,
            };
        }
    }

    /// Try every pending record once. A failed record stays pending and does not stop the others.
    /// Each record whose key is not in `reported` yet is reported if it cannot be delivered.
    async fn deliver_pending(
        &self,
        reported: &mut HashSet<IdempotencyKey>,
    ) -> Result<PassOutcome, SdkError> {
        let _pass = self.pass.lock().await;
        let session_id = self.fence.session_id;
        let pending = self
            .with_store(move |store| store.load_pending_retention_with_scopes(session_id))
            .await?;
        let active_module_id = self.memory.module_identity().module_id.clone();
        let mut outcome = PassOutcome {
            acknowledged: 0,
            next: NextPass::OnWake,
        };

        for ScopedRetentionRecord { record, scope } in pending {
            let key = record.idempotency_key.clone();
            if record.module_id != active_module_id {
                if reported.insert(key) {
                    self.warn(
                        BACKEND_UNAVAILABLE,
                        format!(
                            "retention record `{}` targets memory backend `{}`, but active backend is `{}`; leaving record pending",
                            record.idempotency_key, record.module_id, active_module_id,
                        ),
                    );
                }
                continue;
            }
            match self.deliver(record, &scope).await {
                Ok(true) => outcome.acknowledged += 1,
                Ok(false) => {}
                Err(error) => {
                    let next = next_pass_after(&error);
                    if reported.insert(key.clone()) {
                        self.warn(
                            DELIVERY_FAILED,
                            format!(
                                "memory backend `{active_module_id}` did not store retention record `{key}`; leaving record pending: {error}"
                            ),
                        );
                    }
                    match next {
                        NextPass::OnWake => {}
                        NextPass::AfterDelay => outcome.next = NextPass::AfterDelay,
                        NextPass::Never => {
                            outcome.next = NextPass::Never;
                            return Ok(outcome);
                        }
                    }
                }
            }
        }
        Ok(outcome)
    }

    /// Hand the verified payload to the backend, and acknowledge the record only after the backend
    /// has stored it. A crash in between delivers the record again, which backends ignore by its
    /// idempotency key. `scope` is the one that the exchange was made in.
    ///
    /// A record from before the deletion of its scope is discarded. Kept, it would become memory
    /// again as soon as the backend forgets the deletion.
    async fn deliver(
        &self,
        record: RetentionRecord,
        scope: &ExecutionContextScope,
    ) -> Result<bool, SdkError> {
        let key = record.idempotency_key.clone();
        let payload_ref = record.payload_ref.clone();
        let session_scope = session_blob_scope(record.session_id);
        let context_scope = context_blob_scope(scope);
        let payload = self
            .with_store(move |store| {
                store
                    .load_blob_scoped(&payload_ref, &session_scope)
                    .or_else(|error| {
                        // Older builds stored payloads in other scopes. If they do not have it
                        // either, the error of the right scope is the one to report.
                        store
                            .load_blob_scoped(&payload_ref, &context_scope)
                            .or_else(|_| store.load_blob_scoped(&payload_ref, UNSCOPED_BLOB_SCOPE))
                            .map_err(|_older_scope| error)
                    })
            })
            .await?;

        let retained = tokio::time::timeout(
            RETAIN_TIMEOUT,
            self.memory.retain_exchange(record, &payload, scope),
        )
        .await
        .map_err(|_elapsed| {
            SdkError::TimedOut(format!(
                "no answer within {} seconds",
                RETAIN_TIMEOUT.as_secs()
            ))
        })?;

        let fence = self.fence.clone();
        if let Err(SdkError::MemoryDeleted(_)) = retained {
            self.with_store(move |store| store.discard_retention(&fence, &key))
                .await?;
            return Ok(false);
        }
        retained?;
        self.with_store(move |store| store.ack_retention(&fence, &key))
            .await
    }

    async fn with_store<Output, Work>(&self, work: Work) -> Result<Output, SdkError>
    where
        Output: Send + 'static,
        Work: FnOnce(&SqliteSessionStore) -> Result<Output, SdkError> + Send + 'static,
    {
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || work(&store))
            .await
            .map_err(|error| {
                SdkError::Internal(format!("retention storage task failed: {error}"))
            })?
    }

    fn warn(&self, code: &str, message: String) {
        let message = match &self.redactor {
            Some(redactor) => {
                String::from_utf8_lossy(&redactor.redact_bytes(message.as_bytes())).into_owned()
            }
            None => message,
        };
        publish_event(
            &self.event_tx,
            EngineEvent::Warning {
                code: code.to_owned(),
                message,
            },
        );
    }
}

fn next_pass_after(error: &SdkError) -> NextPass {
    match error {
        SdkError::StaleEpoch(_) | SdkError::FenceConflict(_) => NextPass::Never,
        // The same record fails the same way again. The next resume tries it once more.
        SdkError::InvalidArgument(_)
        | SdkError::NotFound(_)
        | SdkError::CapabilityDenied(_)
        | SdkError::Contract(_) => NextPass::OnWake,
        _ => NextPass::AfterDelay,
    }
}

impl SessionCoordinator {
    /// Deliver the pending (`RetentionRequested`) outbox records of this session now, and return
    /// how many were acknowledged. Turns do not need this, because a background task delivers
    /// their records. A program calls it, with a time limit, before it exits.
    ///
    /// Records are routed by `record.module_id == memory.module_identity().module_id`.
    /// Records addressed to another memory backend are left pending (NEVER acknowledged with
    /// the wrong backend) and emit `EngineEvent::Warning { code: "RETENTION_BACKEND_UNAVAILABLE", .. }`.
    /// Records that the backend did not store stay pending too, and emit
    /// `EngineEvent::Warning { code: "RETENTION_DELIVERY_FAILED", .. }`.
    pub async fn drain_pending_retention(&self) -> Result<usize, RuntimeError> {
        let Some(delivery) = self.retention_delivery() else {
            self.warn_missing_backend(&self.store.load_pending_retention(self.session_id)?);
            return Ok(0);
        };
        let outcome = delivery.deliver_pending(&mut HashSet::new()).await?;
        Ok(outcome.acknowledged)
    }

    /// Wake the background task that delivers the outbox. Returns at once.
    pub(super) fn deliver_retention_in_background(&self) {
        if let Some(delivery) = self.retention_delivery() {
            self.retention.deliver_soon(delivery);
        }
    }

    /// Start what a resumed session does beside its turns: deliver records that an earlier process
    /// left pending, and remove blobs that nothing refers to.
    pub(super) fn start_background_storage_work(&self) {
        if self.memory.is_some() {
            self.deliver_retention_in_background();
        } else {
            self.warn_missing_backend(
                &self
                    .store
                    .load_pending_retention(self.session_id)
                    .unwrap_or_default(),
            );
        }

        let store = self.store.clone();
        let session_id = self.session_id;
        let event_tx = self.event_tx.clone();
        drop(tokio::task::spawn_blocking(move || {
            if let Err(error) = store.collect_session_blobs(session_id) {
                publish_event(
                    &event_tx,
                    EngineEvent::Warning {
                        code: BLOB_COLLECTION_FAILED.to_owned(),
                        message: format!("unused session data was not removed: {error}"),
                    },
                );
            }
        }));
    }

    fn retention_delivery(&self) -> Option<RetentionDelivery> {
        Some(RetentionDelivery {
            store: self.store.clone(),
            memory: Arc::clone(self.memory.as_ref()?),
            fence: self.storage_fence(),
            event_tx: self.event_tx.clone(),
            redactor: self.redactor.clone(),
            pass: self.retention.pass_lock(),
        })
    }

    fn warn_missing_backend(&self, pending: &[RetentionRecord]) {
        for record in pending {
            publish_event(
                &self.event_tx,
                EngineEvent::Warning {
                    code: BACKEND_UNAVAILABLE.to_owned(),
                    message: format!(
                        "retention record `{}` targets memory backend `{}`, but no memory backend is configured; leaving record pending",
                        record.idempotency_key,
                        record.module_id.as_str(),
                    ),
                },
            );
        }
    }

    /// `created_at_unix_ms` is when the content came into being, not when it is committed. A
    /// backend refuses content that is older than the last deletion of its scope.
    pub(super) fn build_retention_records(
        &self,
        entry_id: u64,
        msg: &CanonicalMessage,
        created_at_unix_ms: u64,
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
            created_at_unix_ms,
            acknowledged_at_unix_ms: None,
        }])
    }
}
