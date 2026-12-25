//! SQLite store of the local grants (`grants.sqlite`).

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use oms_contracts::{
    ArtifactDigest, CapabilityEpoch, CapabilitySpec, ContentDigest, ExecutionContextScope,
    ModuleId, ModuleIdentity, ModuleTransport, PolicyEpoch, PublisherId, StoreTrustRootId,
    TargetTriple,
};
use rusqlite::{Connection, TransactionBehavior, params};

use super::{
    context_scope::execution_context_key, grant_import::import_grants_once,
    grant_record::HostGrantRecord,
};
use crate::{
    clock::now_unix_secs,
    data_location::{GRANT_STORE_FILENAME, PROGRAM_DIR_NAMES, SHARED_DIR_NAME, shared_data_home},
    durable_files::ensure_trusted_dir,
    error::StoreError,
    private_database,
};

pub(super) const META_POLICY_EPOCH_KEY: &str = "current_policy_epoch";

pub(super) const META_CAPABILITY_EPOCH_KEY: &str = "current_capability_epoch";

/// What this database is called in errors.
const SUBJECT: &str = "grant store";

/// The columns that [`decode_grant_row`] reads, in its order.
pub(super) const GRANT_COLUMNS: &str = "grant_id, store_trust_root_id, publisher_id, module_id, \
    version, target_triple, transport, artifact_digest, execution_context_json, \
    capability_grants_json, policy_epoch, capability_epoch, approved_at, expires_at_unix_ms, \
    revoked_at";

/// Locally trusted, context-bound Host Grant Store backed by SQLite WAL (`grants.sqlite`).
///
/// Thread-safe and cloneable (`Arc<Mutex<Connection>>`) so `StoreManager` can be shared
/// across async Tokio tasks.
#[derive(Clone)]
pub struct HostGrantStore {
    db_path: PathBuf,
    conn: Arc<Mutex<Connection>>,
}

impl std::fmt::Debug for HostGrantStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostGrantStore")
            .field("db_path", &self.db_path)
            .finish_non_exhaustive()
    }
}

impl HostGrantStore {
    /// Open the grant store that belongs to the data directory of a program.
    ///
    /// The default data directories of `oms` and `oms-next` share
    /// `$XDG_DATA_HOME/oms/grants.sqlite` (`~/.local/share/oms/grants.sqlite`, or
    /// `%LOCALAPPDATA%\oms\grants.sqlite` on Windows), so a grant made in one program counts in the
    /// other. The first use copies the grants from the old file of each
    /// program. Any other directory has its own `grants.sqlite`.
    pub fn open_for_data_dir(data_dir: &Path) -> Result<Self, StoreError> {
        match shared_data_home(data_dir) {
            Some(data_home) => {
                ensure_trusted_dir(data_dir)?;
                Self::open_shared(&data_home)
            }
            None => Self::open(data_dir.join(GRANT_STORE_FILENAME)),
        }
    }

    /// Open the shared grant store below `data_home` and import the old ones.
    pub(super) fn open_shared(data_home: &Path) -> Result<Self, StoreError> {
        let store = Self::open(data_home.join(SHARED_DIR_NAME).join(GRANT_STORE_FILENAME))?;
        let mut conn = store.lock_conn();
        for dir_name in PROGRAM_DIR_NAMES {
            let old_path = data_home.join(dir_name).join(GRANT_STORE_FILENAME);
            import_grants_once(&mut conn, dir_name, &old_path)?;
        }
        drop(conn);
        Ok(store)
    }

    /// Open or initialize `grants.sqlite` in SQLite WAL mode.
    ///
    /// Rejects symlinked database files, paths inside `.git` metadata directories, and files and
    /// directories that belong to another user or that everyone can write.
    pub fn open(db_path: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let db_path = db_path.into();
        let conn = private_database::open(&db_path, SUBJECT)?;
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS store_meta (
                key TEXT PRIMARY KEY NOT NULL,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS host_grants (
                grant_id TEXT PRIMARY KEY NOT NULL,
                store_trust_root_id TEXT NOT NULL,
                publisher_id TEXT NOT NULL,
                module_id TEXT NOT NULL,
                version TEXT NOT NULL,
                target_triple TEXT NOT NULL,
                transport TEXT NOT NULL,
                artifact_digest TEXT NOT NULL,
                execution_context_key TEXT NOT NULL,
                execution_context_json TEXT NOT NULL,
                capability_grants_json TEXT NOT NULL,
                policy_epoch INTEGER NOT NULL,
                capability_epoch INTEGER NOT NULL,
                approved_at INTEGER NOT NULL,
                expires_at_unix_ms INTEGER,
                revoked_at INTEGER,
                UNIQUE(
                    store_trust_root_id,
                    publisher_id,
                    module_id,
                    artifact_digest,
                    execution_context_key
                )
            );

            CREATE INDEX IF NOT EXISTS idx_host_grants_artifact
                ON host_grants (store_trust_root_id, publisher_id, module_id, artifact_digest);

            CREATE INDEX IF NOT EXISTS idx_host_grants_context
                ON host_grants (execution_context_key);

            INSERT OR IGNORE INTO store_meta (key, value) VALUES ('current_policy_epoch', '1');
            INSERT OR IGNORE INTO store_meta (key, value) VALUES ('current_capability_epoch', '1');
            ",
        )?;

        Ok(Self {
            db_path,
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Path to the underlying `grants.sqlite` database file.
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Verify that this Host Grant Store resides strictly OUTSIDE `project_root` (RFC-0001 §5.2).
    pub fn assert_outside_project(&self, project_root: &Path) -> Result<(), StoreError> {
        private_database::ensure_outside_project(&self.db_path, project_root, SUBJECT)
    }

    /// Current monotonic `PolicyEpoch` recorded in `grants.sqlite`.
    pub fn current_policy_epoch(&self) -> Result<PolicyEpoch, StoreError> {
        let conn = self.lock_conn();
        read_meta_u64(&conn, META_POLICY_EPOCH_KEY).map(PolicyEpoch::new)
    }

    /// Increment and persist the monotonic `PolicyEpoch`, invalidating prior grants issued
    /// under earlier policy epochs.
    pub fn advance_policy_epoch(&self) -> Result<PolicyEpoch, StoreError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let cur = PolicyEpoch::new(read_meta_u64(&tx, META_POLICY_EPOCH_KEY)?);
        let next = cur.checked_next()?;
        write_meta_u64(&tx, META_POLICY_EPOCH_KEY, next.as_u64())?;
        tx.commit()?;
        Ok(next)
    }

    /// Current monotonic `CapabilityEpoch` recorded in `grants.sqlite`.
    pub fn current_capability_epoch(&self) -> Result<CapabilityEpoch, StoreError> {
        let conn = self.lock_conn();
        read_meta_u64(&conn, META_CAPABILITY_EPOCH_KEY).map(CapabilityEpoch::new)
    }

    /// Persist an explicit user/admin capability grant bound to the exact cryptographic
    /// [`ModuleIdentity`], [`ExecutionContextScope`], and [`PolicyEpoch`].
    ///
    /// Atomically advances `CapabilityEpoch` and upserts the bound grant record.
    pub fn grant(
        &self,
        identity: &ModuleIdentity,
        context: &ExecutionContextScope,
        capabilities: Vec<CapabilitySpec>,
        policy_epoch: PolicyEpoch,
        expires_at_unix_ms: Option<u64>,
    ) -> Result<HostGrantRecord, StoreError> {
        let context_key = execution_context_key(context);
        let context_json = serde_json::to_string(context)?;
        let caps_json = serde_json::to_string(&capabilities)?;
        let transport_json = serde_json::to_string(&identity.transport)?;
        let approved_at = now_unix_secs();

        let mut conn = self.lock_conn();
        // Another process may change the epoch, so this takes the write lock before it reads.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let cur_cap_epoch = CapabilityEpoch::new(read_meta_u64(&tx, META_CAPABILITY_EPOCH_KEY)?);
        let next_cap_epoch = cur_cap_epoch.checked_next()?;
        write_meta_u64(&tx, META_CAPABILITY_EPOCH_KEY, next_cap_epoch.as_u64())?;

        // Deterministic collision-free grant ID bound to identity + context + capability epoch.
        let grant_id_seed = format!(
            "{}:{}:{}:{}:{}:{}",
            identity.store_trust_root_id,
            identity.publisher_id,
            identity.module_id,
            identity.artifact_digest.as_hex(),
            context_key,
            next_cap_epoch.as_u64()
        );
        let grant_id = format!(
            "grant-{:.24}",
            ContentDigest::sha256_of(grant_id_seed.as_bytes()).as_hex()
        );

        let policy_epoch_i64 = u64_to_sql_i64(policy_epoch.as_u64())?;
        let cap_epoch_i64 = u64_to_sql_i64(next_cap_epoch.as_u64())?;
        let approved_at_i64 = u64_to_sql_i64(approved_at)?;
        let expires_i64 = expires_at_unix_ms.map(u64_to_sql_i64).transpose()?;

        tx.execute(
            "
            INSERT INTO host_grants (
                grant_id,
                store_trust_root_id,
                publisher_id,
                module_id,
                version,
                target_triple,
                transport,
                artifact_digest,
                execution_context_key,
                execution_context_json,
                capability_grants_json,
                policy_epoch,
                capability_epoch,
                approved_at,
                expires_at_unix_ms,
                revoked_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, NULL)
            ON CONFLICT(
                store_trust_root_id,
                publisher_id,
                module_id,
                artifact_digest,
                execution_context_key
            ) DO UPDATE SET
                grant_id = excluded.grant_id,
                version = excluded.version,
                target_triple = excluded.target_triple,
                transport = excluded.transport,
                execution_context_json = excluded.execution_context_json,
                capability_grants_json = excluded.capability_grants_json,
                policy_epoch = excluded.policy_epoch,
                capability_epoch = excluded.capability_epoch,
                approved_at = excluded.approved_at,
                expires_at_unix_ms = excluded.expires_at_unix_ms,
                revoked_at = NULL
            ",
            params![
                grant_id,
                identity.store_trust_root_id.as_str(),
                identity.publisher_id.as_str(),
                identity.module_id.as_str(),
                identity.version.to_string(),
                identity.target_triple.as_str(),
                transport_json,
                identity.artifact_digest.as_hex(),
                context_key,
                context_json,
                caps_json,
                policy_epoch_i64,
                cap_epoch_i64,
                approved_at_i64,
                expires_i64,
            ],
        )?;

        tx.commit()?;

        Ok(HostGrantRecord {
            grant_id,
            identity: identity.clone(),
            execution_context_scope: context.clone(),
            capabilities,
            policy_epoch,
            capability_epoch: next_cap_epoch,
            approved_at_unix_secs: approved_at,
            expires_at_unix_ms,
            revoked_at_unix_secs: None,
        })
    }

    /// Revoke the context-bound grant for `(identity, context)` and increment `CapabilityEpoch`.
    /// Returns `true` if an active grant was revoked.
    pub fn revoke(
        &self,
        identity: &ModuleIdentity,
        context: &ExecutionContextScope,
    ) -> Result<bool, StoreError> {
        let context_key = execution_context_key(context);
        let revoked_at = u64_to_sql_i64(now_unix_secs())?;

        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "
            UPDATE host_grants
               SET revoked_at = ?1
             WHERE store_trust_root_id = ?2
               AND publisher_id = ?3
               AND module_id = ?4
               AND artifact_digest = ?5
               AND execution_context_key = ?6
               AND revoked_at IS NULL
            ",
            params![
                revoked_at,
                identity.store_trust_root_id.as_str(),
                identity.publisher_id.as_str(),
                identity.module_id.as_str(),
                identity.artifact_digest.as_hex(),
                context_key,
            ],
        )?;
        if changed > 0 {
            let cur = CapabilityEpoch::new(read_meta_u64(&tx, META_CAPABILITY_EPOCH_KEY)?);
            let next = cur.checked_next()?;
            write_meta_u64(&tx, META_CAPABILITY_EPOCH_KEY, next.as_u64())?;
        }
        tx.commit()?;
        Ok(changed > 0)
    }

    /// Revoke every active grant of `module_id` in `context`, for all versions and stores, and
    /// increment `CapabilityEpoch`. Returns the grants that were revoked.
    pub fn revoke_module(
        &self,
        module_id: &str,
        context: &ExecutionContextScope,
    ) -> Result<Vec<HostGrantRecord>, StoreError> {
        let context_key = execution_context_key(context);
        let revoked_at = now_unix_secs();

        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut stmt = tx.prepare(&format!(
            "
            UPDATE host_grants
               SET revoked_at = ?1
             WHERE module_id = ?2
               AND execution_context_key = ?3
               AND revoked_at IS NULL
            RETURNING {GRANT_COLUMNS}
            ",
        ))?;
        let rows = stmt.query_map(
            params![u64_to_sql_i64(revoked_at)?, module_id, context_key],
            decode_grant_row,
        )?;
        let mut revoked = Vec::new();
        for row in rows {
            revoked.push(row??);
        }
        drop(stmt);
        if !revoked.is_empty() {
            let current = CapabilityEpoch::new(read_meta_u64(&tx, META_CAPABILITY_EPOCH_KEY)?);
            write_meta_u64(
                &tx,
                META_CAPABILITY_EPOCH_KEY,
                current.checked_next()?.as_u64(),
            )?;
        }
        tx.commit()?;
        Ok(revoked)
    }

    /// List all active (non-revoked) grants bound strictly to `context`.
    pub(crate) fn list_grants_for_context(
        &self,
        context: &ExecutionContextScope,
    ) -> Result<Vec<HostGrantRecord>, StoreError> {
        let context_key = execution_context_key(context);
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(&format!(
            "
            SELECT {GRANT_COLUMNS}
              FROM host_grants
             WHERE execution_context_key = ?1
               AND revoked_at IS NULL
             ORDER BY module_id ASC, approved_at DESC
            ",
        ))?;
        let rows = stmt.query_map(params![context_key], decode_grant_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// List all active (non-revoked) grants across all execution contexts.
    pub(crate) fn list_all_grants(&self) -> Result<Vec<HostGrantRecord>, StoreError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(&format!(
            "
            SELECT {GRANT_COLUMNS}
              FROM host_grants
             WHERE revoked_at IS NULL
             ORDER BY execution_context_key ASC, module_id ASC
            ",
        ))?;
        let rows = stmt.query_map([], decode_grant_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    pub(super) fn lock_conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Decode a row of [`GRANT_COLUMNS`]. A value that this version does not know is an error, so such
/// a grant never authorizes anything.
pub(super) fn decode_grant_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<HostGrantRecord, StoreError>> {
    let grant_id: String = row.get(0)?;
    let store_trust_root_id: String = row.get(1)?;
    let publisher_id: String = row.get(2)?;
    let module_id: String = row.get(3)?;
    let version: String = row.get(4)?;
    let target_triple: String = row.get(5)?;
    let transport_json: String = row.get(6)?;
    let artifact_digest: String = row.get(7)?;
    let context_json: String = row.get(8)?;
    let caps_json: String = row.get(9)?;
    let policy_epoch: i64 = row.get(10)?;
    let capability_epoch: i64 = row.get(11)?;
    let approved_at: i64 = row.get(12)?;
    let expires_at: Option<i64> = row.get(13)?;
    let revoked_at: Option<i64> = row.get(14)?;

    Ok((|| -> Result<HostGrantRecord, StoreError> {
        let transport: ModuleTransport = serde_json::from_str(&transport_json)?;
        let version = semver::Version::parse(&version).map_err(|error| {
            StoreError::InvalidStoreIndex(format!("corrupt grant version '{version}': {error}"))
        })?;
        let identity = ModuleIdentity {
            store_trust_root_id: StoreTrustRootId::new(store_trust_root_id)?,
            publisher_id: PublisherId::new(publisher_id)?,
            module_id: ModuleId::new(module_id)?,
            version,
            target_triple: TargetTriple::new(target_triple)?,
            transport,
            artifact_digest: ArtifactDigest::from_hex(artifact_digest)?,
        };
        let execution_context_scope: ExecutionContextScope = serde_json::from_str(&context_json)?;
        let capabilities: Vec<CapabilitySpec> = serde_json::from_str(&caps_json)?;
        Ok(HostGrantRecord {
            grant_id,
            identity,
            execution_context_scope,
            capabilities,
            policy_epoch: PolicyEpoch::new(sql_i64_to_u64(policy_epoch)?),
            capability_epoch: CapabilityEpoch::new(sql_i64_to_u64(capability_epoch)?),
            approved_at_unix_secs: sql_i64_to_u64(approved_at)?,
            expires_at_unix_ms: expires_at.map(sql_i64_to_u64).transpose()?,
            revoked_at_unix_secs: revoked_at.map(sql_i64_to_u64).transpose()?,
        })
    })())
}

pub(super) fn read_meta_u64(conn: &Connection, key: &str) -> Result<u64, StoreError> {
    let val: String = conn.query_row(
        "SELECT value FROM main.store_meta WHERE key = ?1",
        params![key],
        |row| row.get(0),
    )?;
    val.parse::<u64>().map_err(|error| {
        StoreError::InvalidStoreIndex(format!("corrupt store_meta '{key}': {error}"))
    })
}

pub(super) fn write_meta_u64(conn: &Connection, key: &str, value: u64) -> Result<(), StoreError> {
    conn.execute(
        "INSERT OR REPLACE INTO main.store_meta (key, value) VALUES (?1, ?2)",
        params![key, value.to_string()],
    )?;
    Ok(())
}

pub(super) fn u64_to_sql_i64(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| {
        StoreError::InvalidStoreIndex(format!("integer {value} exceeds SQLite i64 range"))
    })
}

fn sql_i64_to_u64(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| {
        StoreError::InvalidStoreIndex(format!("negative integer {value} in grant store"))
    })
}

#[cfg(test)]
mod tests {
    use std::{sync::Barrier, thread};

    use oms_contracts::{ContentDigest, PolicyEpoch};
    use tempfile::TempDir;

    use super::*;

    fn identity(module_id: &str) -> ModuleIdentity {
        ModuleIdentity {
            store_trust_root_id: StoreTrustRootId::new("root").unwrap(),
            publisher_id: PublisherId::new("publisher").unwrap(),
            module_id: ModuleId::new(module_id).unwrap(),
            version: semver::Version::new(0, 1, 0),
            target_triple: TargetTriple::new("x86_64-unknown-linux-gnu").unwrap(),
            transport: ModuleTransport::NativeRpcStdio,
            artifact_digest: ArtifactDigest::sha256_of(module_id.as_bytes()),
        }
    }

    #[test]
    fn grants_of_several_processes_wait_for_each_other() {
        const WRITERS: usize = 4;
        const GRANTS: u64 = 8;
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("grants.sqlite");
        let store = HostGrantStore::open(&db_path).unwrap();
        // All writers start at once, or each could finish before the next one begins.
        let start = Barrier::new(WRITERS);

        thread::scope(|scope| {
            for writer in 0..WRITERS {
                // A connection of its own, like another process.
                let other = HostGrantStore::open(&db_path).unwrap();
                let start = &start;
                scope.spawn(move || {
                    let mut first_error = None;
                    for number in 0..GRANTS {
                        // Start every round together so all writers contend on each round and no
                        // writer can loop ahead and starve the others behind SQLite's polling busy
                        // handler on slow disks.
                        start.wait();
                        if first_error.is_some() {
                            continue;
                        }
                        if let Err(error) = other.grant(
                            &identity(&format!("module-{writer}-{number}")),
                            &ExecutionContextScope::UserGlobal,
                            Vec::new(),
                            PolicyEpoch::initial(),
                            None,
                        ) {
                            first_error = Some(error);
                        }
                    }
                    assert!(
                        first_error.is_none(),
                        "writer {writer} failed: {first_error:?}"
                    );
                });
            }
        });
        let grants = u64::try_from(WRITERS).unwrap() * GRANTS;
        let stored = store.list_all_grants().unwrap().len();
        assert_eq!(u64::try_from(stored).unwrap(), grants);
        let epoch = store.current_capability_epoch().unwrap().as_u64();
        assert_eq!(epoch, 1 + grants);
    }

    #[test]
    fn a_capability_that_this_version_does_not_know_denies() {
        let dir = TempDir::new().unwrap();
        let store = HostGrantStore::open(dir.path().join("grants.sqlite")).unwrap();
        let module = identity("module");
        let context = ExecutionContextScope::Project {
            project_fingerprint: ContentDigest::sha256_of(b"project"),
            label: None,
        };
        let epoch = PolicyEpoch::initial();
        store
            .grant(&module, &context, Vec::new(), epoch, None)
            .unwrap();
        let check = || store.is_authorized(&module, &context, &[], epoch);
        assert!(check().unwrap().is_authorized());

        store
            .lock_conn()
            .execute(
                r#"UPDATE host_grants SET capability_grants_json = '[{"kind":"from_the_future"}]'"#,
                [],
            )
            .unwrap();
        assert!(check().is_err());
    }
}
