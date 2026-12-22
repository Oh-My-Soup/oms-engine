//! Exchanges that the runtime handed over for retention.

use oms_contracts::{
    ContentDigest, ExecutionContextScope, IdempotencyKey, RetentionRecord, SessionId,
};
use oms_sdk::SdkError;
use rusqlite::{OptionalExtension, TransactionBehavior, params};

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
        let sid_i64 = u64_to_i64(record.session_id.as_u64(), "session_id")?;
        let bid_i64 = u64_to_i64(record.branch_id.as_u64(), "branch_id")?;
        let entry_i64 = u64_to_i64(record.exchange_entry_id, "exchange_entry_id")?;
        let created_at_i64 = u64_to_i64(record.created_at_unix_ms, "created_at_unix_ms")?;
        let retained_at_i64 = u64_to_i64(now_unix_ms(), "retained_at")?;
        let record_json = serde_json::to_string(record).map_err(|error| {
            SdkError::Internal(format!("failed to serialize RetentionRecord: {error}"))
        })?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let erased_later: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM scope_erasures WHERE scope_key = ?1 AND erased_at > ?2",
                params![skey, created_at_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        if erased_later.is_some() {
            return Err(SdkError::CapabilityDenied(format!(
                "retention record `{}` is older than the deletion of its memory scope",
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

        // Idempotent by IdempotencyKey: duplicate retention delivery is a no-op! A row without
        // content comes from an older build or was over the size limit.
        tx.execute(
            "INSERT INTO retained_exchanges
                (idempotency_key, session_id, branch_id, exchange_entry_id, module_id, payload_ref, record_json, retained_at, scope_key, payload)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT (idempotency_key) DO UPDATE
                 SET scope_key = excluded.scope_key, payload = excluded.payload
                 WHERE retained_exchanges.payload IS NULL",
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
                payload
            ],
        )
        .map_err(sqlite_err)?;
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
            params![skey, MAX_RETAINED_BYTES_PER_SCOPE],
        )
        .map_err(sqlite_err)?;

        tx.commit().map_err(sqlite_err)?;
        Ok(())
    }
}
