//! SQLite-backed dynamic model discovery cache (`models.db`) with configurable TTL and
//! automatic invalidation whenever the compile-time bundled catalog's SHA-256 fingerprint
//! changes (`[P0-06]`).

use std::{
    path::Path,
    sync::{Arc, Mutex},
};

use oms_platform_user::private;
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};

use crate::{
    bundled::{CatalogModel, bundled_catalog_fingerprint, normalize_provider_id},
    error::CatalogError,
};

/// Default TTL for cached live provider discovery snapshots (6 hours).
pub const DEFAULT_MODEL_CACHE_TTL_MS: u64 = 6 * 60 * 60 * 1_000;

/// Maximum cached models persisted for any single provider (`CS-37`).
pub const MAX_CACHED_MODELS_PER_PROVIDER: usize = 2_048;

const META_KEY_BUNDLED_FINGERPRINT: &str = "bundled_catalog_fingerprint";

/// SQLite-backed `models.db` cache for dynamically discovered provider models.
///
/// Automatically clears stale cached discovery entries whenever the active bundled catalog
/// SHA-256 fingerprint differs from the fingerprint persisted in `cache_meta`.
#[derive(Clone)]
pub struct ModelCacheDb {
    conn: Arc<Mutex<Connection>>,
    ttl_ms: u64,
    bundled_fingerprint: String,
}

impl std::fmt::Debug for ModelCacheDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModelCacheDb")
            .field("ttl_ms", &self.ttl_ms)
            .field("bundled_fingerprint", &self.bundled_fingerprint)
            .finish_non_exhaustive()
    }
}

impl ModelCacheDb {
    /// Open or create a file-backed `models.db` cache using the compile-time bundled catalog
    /// SHA-256 fingerprint.
    pub fn open(path: impl AsRef<Path>, ttl_ms: u64) -> Result<Self, CatalogError> {
        Self::open_with_fingerprint(path, ttl_ms, bundled_catalog_fingerprint())
    }

    /// Open an isolated in-memory `ModelCacheDb` using the compile-time bundled catalog
    /// SHA-256 fingerprint.
    pub fn open_in_memory(ttl_ms: u64) -> Result<Self, CatalogError> {
        Self::open_in_memory_with_fingerprint(ttl_ms, bundled_catalog_fingerprint())
    }

    /// Open or create a file-backed `models.db` cache with an explicit bundled catalog
    /// fingerprint (useful for deterministic upgrade/invalidation tests).
    pub fn open_with_fingerprint(
        path: impl AsRef<Path>,
        ttl_ms: u64,
        bundled_fingerprint: &str,
    ) -> Result<Self, CatalogError> {
        validate_cache_args(ttl_ms, bundled_fingerprint)?;
        let path = path.as_ref();
        prepare_private_cache_file(path)?;

        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(sqlite_err)?;

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;",
        )
        .map_err(sqlite_err)?;

        let cache = Self::init_connection(conn, ttl_ms, bundled_fingerprint.to_owned())?;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort post-open permission hardening on models.db"
        )]
        let _ = private::restrict_existing(path);
        Ok(cache)
    }

    /// Open an in-memory `ModelCacheDb` with an explicit bundled catalog fingerprint.
    pub fn open_in_memory_with_fingerprint(
        ttl_ms: u64,
        bundled_fingerprint: &str,
    ) -> Result<Self, CatalogError> {
        validate_cache_args(ttl_ms, bundled_fingerprint)?;
        let conn = Connection::open_in_memory().map_err(sqlite_err)?;
        Self::init_connection(conn, ttl_ms, bundled_fingerprint.to_owned())
    }

    fn init_connection(
        mut conn: Connection,
        ttl_ms: u64,
        bundled_fingerprint: String,
    ) -> Result<Self, CatalogError> {
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS cache_meta (
                 meta_key   TEXT PRIMARY KEY,
                 meta_value TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS discovered_models (
                 provider_id        TEXT NOT NULL,
                 model_id           TEXT NOT NULL,
                 model_json         TEXT NOT NULL,
                 fetched_at_unix_ms INTEGER NOT NULL CHECK (fetched_at_unix_ms >= 0),
                 ttl_ms             INTEGER NOT NULL CHECK (ttl_ms >= 1),
                 PRIMARY KEY (provider_id, model_id)
             );
             CREATE INDEX IF NOT EXISTS idx_discovered_models_provider
                 ON discovered_models (provider_id, fetched_at_unix_ms);",
        )
        .map_err(sqlite_err)?;

        let stored_fp: Option<String> = tx
            .query_row(
                "SELECT meta_value FROM cache_meta WHERE meta_key = ?1",
                params![META_KEY_BUNDLED_FINGERPRINT],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;

        if stored_fp.as_deref() != Some(bundled_fingerprint.as_str()) {
            // Bundled catalog changed: automatically invalidate stale cached snapshots!
            tx.execute("DELETE FROM discovered_models", [])
                .map_err(sqlite_err)?;
            tx.execute(
                "INSERT INTO cache_meta (meta_key, meta_value) VALUES (?1, ?2)
                 ON CONFLICT (meta_key) DO UPDATE SET meta_value = excluded.meta_value",
                params![META_KEY_BUNDLED_FINGERPRINT, &bundled_fingerprint],
            )
            .map_err(sqlite_err)?;
        }

        tx.commit().map_err(sqlite_err)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            ttl_ms,
            bundled_fingerprint,
        })
    }

    /// Configured default TTL in milliseconds.
    pub const fn ttl_ms(&self) -> u64 {
        self.ttl_ms
    }

    /// Active bundled catalog SHA-256 fingerprint enforced by this cache.
    pub fn bundled_fingerprint(&self) -> &str {
        &self.bundled_fingerprint
    }

    /// Store a provider's discovered models atomically, replacing any previous cached snapshot
    /// for that provider.
    pub fn put_provider_models(
        &self,
        provider_id: &str,
        models: &[CatalogModel],
        fetched_at_unix_ms: u64,
        ttl_override_ms: Option<u64>,
    ) -> Result<(), CatalogError> {
        let canonical = normalize_provider_id(provider_id);
        if canonical.is_empty() {
            return Err(CatalogError::InvalidArgument(
                "provider_id must not be empty".to_owned(),
            ));
        }
        let effective_ttl = ttl_override_ms.unwrap_or(self.ttl_ms);
        if effective_ttl == 0 {
            return Err(CatalogError::InvalidArgument(
                "cache ttl_ms must be >= 1".to_owned(),
            ));
        }
        if models.len() > MAX_CACHED_MODELS_PER_PROVIDER {
            return Err(CatalogError::InvalidArgument(format!(
                "provider `{canonical}` model count {} exceeds cache limit {MAX_CACHED_MODELS_PER_PROVIDER}",
                models.len()
            )));
        }

        let fetched_i64 = u64_to_i64(fetched_at_unix_ms, "fetched_at_unix_ms")?;
        let ttl_i64 = u64_to_i64(effective_ttl, "ttl_ms")?;

        let mut serialized: Vec<(String, String)> = Vec::with_capacity(models.len());
        for model in models {
            model.validate()?;
            let mut normalized = model.clone();
            normalized.provider.clone_from(&canonical);
            let json = serde_json::to_string(&normalized)?;
            serialized.push((normalized.id, json));
        }

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        tx.execute(
            "DELETE FROM discovered_models WHERE provider_id = ?1",
            params![canonical],
        )
        .map_err(sqlite_err)?;

        {
            let mut stmt = tx
                .prepare(
                    "INSERT OR REPLACE INTO discovered_models
                         (provider_id, model_id, model_json, fetched_at_unix_ms, ttl_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                )
                .map_err(sqlite_err)?;
            for (model_id, model_json) in serialized {
                stmt.execute(params![
                    &canonical,
                    model_id,
                    model_json,
                    fetched_i64,
                    ttl_i64
                ])
                .map_err(sqlite_err)?;
            }
        }

        tx.commit().map_err(sqlite_err)?;
        Ok(())
    }

    /// Load a provider's cached discovery models if present and unexpired at `now_unix_ms`.
    ///
    /// Returns `Ok(None)` when no rows exist or any row's TTL has elapsed
    /// (`now_unix_ms >= fetched_at_unix_ms + ttl_ms`), or when the stored bundled catalog
    /// fingerprint no longer matches [`Self::bundled_fingerprint`].
    pub fn get_provider_models(
        &self,
        provider_id: &str,
        now_unix_ms: u64,
    ) -> Result<Option<Vec<CatalogModel>>, CatalogError> {
        let canonical = normalize_provider_id(provider_id);
        if canonical.is_empty() {
            return Err(CatalogError::InvalidArgument(
                "provider_id must not be empty".to_owned(),
            ));
        }

        let conn = self.lock_conn()?;
        let stored_fp: Option<String> = conn
            .query_row(
                "SELECT meta_value FROM cache_meta WHERE meta_key = ?1",
                params![META_KEY_BUNDLED_FINGERPRINT],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        if stored_fp.as_deref() != Some(self.bundled_fingerprint.as_str()) {
            return Ok(None);
        }

        let mut stmt = conn
            .prepare(
                "SELECT model_json, fetched_at_unix_ms, ttl_ms
                 FROM discovered_models
                 WHERE provider_id = ?1
                 ORDER BY rowid ASC",
            )
            .map_err(sqlite_err)?;

        let rows = stmt
            .query_map(params![canonical], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })
            .map_err(sqlite_err)?;

        let mut models = Vec::new();
        for row in rows {
            let (json, fetched_i64, ttl_i64) = row.map_err(sqlite_err)?;
            let fetched = i64_to_u64(fetched_i64, "fetched_at_unix_ms")?;
            let ttl = i64_to_u64(ttl_i64, "ttl_ms")?;
            if now_unix_ms >= fetched.saturating_add(ttl) {
                return Ok(None);
            }
            let model: CatalogModel = serde_json::from_str(&json)?;
            models.push(model);
        }

        if models.is_empty() {
            Ok(None)
        } else {
            Ok(Some(models))
        }
    }

    /// Delete cached discovery entries for one provider. Returns deleted row count.
    pub fn invalidate_provider(&self, provider_id: &str) -> Result<usize, CatalogError> {
        let canonical = normalize_provider_id(provider_id);
        let conn = self.lock_conn()?;
        conn.execute(
            "DELETE FROM discovered_models WHERE provider_id = ?1",
            params![canonical],
        )
        .map_err(sqlite_err)
    }

    /// Delete all cached discovery entries across every provider. Returns deleted row count.
    pub fn invalidate_all(&self) -> Result<usize, CatalogError> {
        let conn = self.lock_conn()?;
        conn.execute("DELETE FROM discovered_models", [])
            .map_err(sqlite_err)
    }

    /// Remove all expired rows at `now_unix_ms`. Returns deleted row count.
    pub fn prune_expired(&self, now_unix_ms: u64) -> Result<usize, CatalogError> {
        let now_i64 = u64_to_i64(now_unix_ms, "now_unix_ms")?;
        let conn = self.lock_conn()?;
        conn.execute(
            "DELETE FROM discovered_models WHERE fetched_at_unix_ms + ttl_ms <= ?1",
            params![now_i64],
        )
        .map_err(sqlite_err)
    }

    /// List canonical provider IDs that have at least one unexpired cached entry at `now_unix_ms`.
    pub fn list_cached_providers(&self, now_unix_ms: u64) -> Result<Vec<String>, CatalogError> {
        let now_i64 = u64_to_i64(now_unix_ms, "now_unix_ms")?;
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT DISTINCT provider_id
                 FROM discovered_models
                 WHERE fetched_at_unix_ms + ttl_ms > ?1
                 ORDER BY provider_id ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![now_i64], |row| row.get::<_, String>(0))
            .map_err(sqlite_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(sqlite_err)
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, CatalogError> {
        self.conn
            .lock()
            .map_err(|_| CatalogError::CacheDb("model cache mutex poisoned".to_owned()))
    }
}

fn validate_cache_args(ttl_ms: u64, bundled_fingerprint: &str) -> Result<(), CatalogError> {
    if ttl_ms == 0 {
        return Err(CatalogError::InvalidArgument(
            "model cache ttl_ms must be >= 1".to_owned(),
        ));
    }
    if bundled_fingerprint.trim().is_empty() {
        return Err(CatalogError::InvalidArgument(
            "bundled_fingerprint must not be empty".to_owned(),
        ));
    }
    Ok(())
}

fn prepare_private_cache_file(path: &Path) -> Result<(), CatalogError> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(CatalogError::InvalidArgument(format!(
                "refusing to open symlinked model cache `{}`",
                path.display()
            )));
        }
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            match std::fs::symlink_metadata(parent) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(CatalogError::InvalidArgument(format!(
                        "refusing model cache inside symlinked directory `{}`",
                        parent.display()
                    )));
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    private::create_dir_all(parent)?;
                }
                Err(error) => return Err(CatalogError::Io(error)),
            }
        }
    }
    match private::create_new_file(path) {
        Ok(_file) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(CatalogError::Io(error)),
    }
}

fn u64_to_i64(value: u64, field: &str) -> Result<i64, CatalogError> {
    i64::try_from(value).map_err(|_| {
        CatalogError::InvalidArgument(format!("field `{field}` value {value} exceeds i64::MAX"))
    })
}

fn i64_to_u64(value: i64, field: &str) -> Result<u64, CatalogError> {
    u64::try_from(value)
        .map_err(|_| CatalogError::CacheDb(format!("corrupt negative integer in column `{field}`")))
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "passed directly to Result::map_err"
)]
fn sqlite_err(error: rusqlite::Error) -> CatalogError {
    CatalogError::CacheDb(error.to_string())
}
