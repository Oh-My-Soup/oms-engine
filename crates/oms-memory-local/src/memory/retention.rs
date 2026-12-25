//! Exchanges that the runtime handed over for retention.

use oms_contracts::{
    ContentDigest, ExecutionContextScope, IdempotencyKey, RetentionRecord, SessionId,
};
use oms_sdk::SdkError;
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};

use super::{LocalMemorySystem, database::sqlite_err, now_unix_ms, scope_key, u64_to_i64};

/// Payload bytes of retained exchanges that a scope can hold. Beyond it, the oldest payloads are
/// removed and only their records stay.
const MAX_RETAINED_BYTES_PER_SCOPE: i64 = 64 * 1024 * 1024;

impl LocalMemorySystem {
    /// Check whether a retention outbox record with `idempotency_key` has been retained.
    pub fn is_retained(&self, idempotency_key: &IdempotencyKey) -> Result<bool, SdkError> {
        let conn = self.lock_conn()?;
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM retained_exchanges WHERE idempotency_key = ?1",
                params![idempotency_key.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        Ok(found.is_some())
    }

    /// Load all retained exchange records for `session_id` in deterministic order.
    pub fn retained_records(
        &self,
        session_id: SessionId,
    ) -> Result<Vec<RetentionRecord>, SdkError> {
        let sid_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT record_json FROM retained_exchanges
                 WHERE session_id = ?1
                 ORDER BY exchange_entry_id ASC, idempotency_key ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![sid_i64], |row| row.get::<_, String>(0))
            .map_err(sqlite_err)?;
        let mut out = Vec::new();
        for row in rows {
            let json = row.map_err(sqlite_err)?;
            let rec: RetentionRecord = serde_json::from_str(&json).map_err(|error| {
                SdkError::Internal(format!("corrupt retained record_json: {error}"))
            })?;
            out.push(rec);
        }
        Ok(out)
    }

    /// Load the stored content of a retained exchange. Returns `None` if the exchange is not
    /// retained, or if its content was removed because the scope reached its size limit.
    pub fn retained_payload(
        &self,
        idempotency_key: &IdempotencyKey,
    ) -> Result<Option<Vec<u8>>, SdkError> {
        let conn = self.lock_conn()?;
        let payload: Option<Option<Vec<u8>>> = conn
            .query_row(
                "SELECT payload FROM retained_exchanges WHERE idempotency_key = ?1",
                params![idempotency_key.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        Ok(payload.flatten())
    }

    pub(super) fn retain_exchange_sync(
        &self,
        record: &RetentionRecord,
        payload: &[u8],
        scope: &ExecutionContextScope,
    ) -> Result<(), SdkError> {
        if record.module_id != self.identity.module_id {
            return Err(SdkError::InvalidArgument(format!(
                "retention record `{}` addressed to module `{}`, but this LocalMemorySystem is `{}`",
                record.idempotency_key,
                record.module_id.as_str(),
                self.identity.module_id.as_str()
            )));
        }
        let payload_ref = format!("blob:sha256:{}", ContentDigest::sha256_of(payload).as_hex());
        if record.payload_ref.as_str() != payload_ref {
            return Err(SdkError::InvalidArgument(format!(
                "payload of retention record `{}` does not match its digest",
                record.idempotency_key
            )));
        }
        let skey = scope_key(scope);
        let scope_json = serde_json::to_string(scope)
            .map_err(|error| SdkError::Internal(format!("failed to serialize scope: {error}")))?;
        let session_key = scope_key(&ExecutionContextScope::Session {
            session_id: record.session_id,
            branch_id: record.branch_id,
        });
        let sid_i64 = u64_to_i64(record.session_id.as_u64(), "session_id")?;
        let bid_i64 = u64_to_i64(record.branch_id.as_u64(), "branch_id")?;
        let entry_i64 = u64_to_i64(record.exchange_entry_id, "exchange_entry_id")?;
        let created_at_i64 = u64_to_i64(record.created_at_unix_ms, "created_at_unix_ms")?;
        let now_i64 = u64_to_i64(now_unix_ms(), "retained_at")?;
        let record_json = serde_json::to_string(record).map_err(|error| {
            SdkError::Internal(format!("failed to serialize RetentionRecord: {error}"))
        })?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let erased_at_or_after: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM scope_erasures WHERE scope_key IN (?1, ?2) AND erased_at >= ?3
                 UNION
                 SELECT 1 FROM deleted_scopes WHERE scope_key IN (?1, ?2) AND deleted_at >= ?3
                 LIMIT 1",
                params![skey, session_key, created_at_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        if erased_at_or_after.is_some() {
            return Err(SdkError::MemoryDeleted(format!(
                "retention record `{}` is older than or concurrent with the deletion of its memory scope or session",
                record.idempotency_key
            )));
        }

        // Session IDs start again when the session database is replaced, so a known key can name
        // another exchange. It is stored under a key of its own.
        let known_ref: Option<String> = tx
            .query_row(
                "SELECT payload_ref FROM retained_exchanges WHERE idempotency_key = ?1",
                params![record.idempotency_key.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        let stored_key = match known_ref {
            Some(known) if known != payload_ref => {
                format!("{}#{payload_ref}", record.idempotency_key)
            }
            _ => record.idempotency_key.as_str().to_owned(),
        };

        // The size limit goes by this time. If the clock was set back, the new exchange must not
        // count as the oldest one.
        let newest: Option<i64> = tx
            .query_row(
                "SELECT MAX(retained_at) FROM retained_exchanges WHERE scope_key = ?1",
                params![skey],
                |row| row.get(0),
            )
            .map_err(sqlite_err)?;
        let retained_at_i64 = newest.map_or(now_i64, |newest| newest.max(now_i64));

        // Idempotent by IdempotencyKey: duplicate retention delivery is a no-op! A row without
        // content comes from an older build or was over the size limit.
        tx.execute(
            "INSERT INTO retained_exchanges
                (idempotency_key, session_id, branch_id, exchange_entry_id, module_id, payload_ref, record_json, retained_at, scope_key, scope_json, payload)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT (idempotency_key) DO UPDATE
                 SET scope_key = excluded.scope_key,
                     scope_json = COALESCE(excluded.scope_json, retained_exchanges.scope_json),
                     payload = CASE
                         WHEN retained_exchanges.payload IS NULL THEN excluded.payload
                         ELSE retained_exchanges.payload
                     END
                 WHERE retained_exchanges.payload IS NULL OR retained_exchanges.scope_json IS NULL",
            params![
                stored_key,
                sid_i64,
                bid_i64,
                entry_i64,
                record.module_id.as_str(),
                payload_ref,
                record_json,
                retained_at_i64,
                skey,
                scope_json,
                payload
            ],
        )
        .map_err(sqlite_err)?;
        // A post-erasure exchange (`created_at_unix_ms > deleted_at`) reactivates `skey` so
        // `consolidate_scope` can drain it; `scope_erasures` remains intact as the permanent
        // pre-deletion filter for any older in-flight exchanges.
        tx.execute(
            "DELETE FROM deleted_scopes WHERE scope_key = ?1",
            params![skey],
        )
        .map_err(sqlite_err)?;
        remove_oldest_payloads(&tx, &skey, MAX_RETAINED_BYTES_PER_SCOPE)?;

        tx.commit().map_err(sqlite_err)?;
        Ok(())
    }
}

/// Keep at most `max_bytes` of payload in a scope, those of the newest exchanges.
fn remove_oldest_payloads(
    tx: &Transaction<'_>,
    scope_key: &str,
    max_bytes: i64,
) -> Result<(), SdkError> {
    tx.execute(
        "UPDATE retained_exchanges SET payload = NULL
         WHERE rowid IN (
             SELECT id FROM (
                 SELECT rowid AS id,
                        SUM(LENGTH(payload)) OVER (
                            ORDER BY retained_at DESC, rowid DESC
                        ) AS newer_bytes
                 FROM retained_exchanges
                 WHERE scope_key = ?1 AND payload IS NOT NULL
             )
             WHERE newer_bytes > ?2
         )",
        params![scope_key, max_bytes],
    )
    .map_err(sqlite_err)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use oms_contracts::{BlobRef, BranchId, RetentionStatus};

    use super::*;

    #[test]
    fn the_newest_exchange_stays_after_the_clock_was_set_back() {
        let memory = LocalMemorySystem::open_in_memory().unwrap();
        let scope = ExecutionContextScope::UserGlobal;
        let retain = |entry_id: u64, payload: &[u8]| {
            let digest = ContentDigest::sha256_of(payload);
            let record = RetentionRecord {
                idempotency_key: IdempotencyKey::new(format!("ret:{entry_id}")).unwrap(),
                exchange_entry_id: entry_id,
                module_id: memory.identity.module_id.clone(),
                session_id: SessionId::new(1),
                branch_id: BranchId::new(1),
                status: RetentionStatus::RetentionRequested,
                payload_ref: BlobRef::new(format!("blob:sha256:{}", digest.as_hex())).unwrap(),
                created_at_unix_ms: entry_id,
                acknowledged_at_unix_ms: None,
            };
            memory
                .retain_exchange_sync(&record, payload, &scope)
                .unwrap();
            record.idempotency_key
        };
        let older = retain(1, b"older");
        memory
            .lock_conn()
            .unwrap()
            .execute(
                "UPDATE retained_exchanges SET retained_at = 4000000000000",
                [],
            )
            .unwrap();
        let newer = retain(2, b"newer");

        let mut conn = memory.lock_conn().unwrap();
        let tx = conn.transaction().unwrap();
        remove_oldest_payloads(&tx, &scope_key(&scope), 5).unwrap();
        tx.commit().unwrap();
        drop(conn);
        assert_eq!(memory.retained_payload(&older).unwrap(), None);
        assert_eq!(
            memory.retained_payload(&newer).unwrap(),
            Some(b"newer".to_vec())
        );
    }
}
