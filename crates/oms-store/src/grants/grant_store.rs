//! SQLite store of the local grants (`grants.sqlite`).

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use oms_contracts::{
    ArtifactDigest, CapabilityEpoch, CapabilityGrant, CapabilitySpec, ContentDigest,
    ExecutionContextScope, ModuleId, ModuleIdentity, ModuleTransport, PolicyEpoch, PublisherId,
    StoreTrustRootId, TargetTriple,
};
use oms_platform_fs_safe::names::is_git_dir_name;
use oms_platform_user::{canonicalize, private};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use super::{
    capability_containment::capability_is_satisfied_by, context_scope::execution_context_key,
    grant_import::import_grants_once,
};
use crate::{
    clock::{now_unix_ms, now_unix_secs},
    data_location::{GRANT_STORE_FILENAME, PROGRAM_DIR_NAMES, SHARED_DIR_NAME, shared_data_home},
    durable_files::{check_trusted, ensure_trusted_dir},
    error::StoreError,
};

pub(super) const META_POLICY_EPOCH_KEY: &str = "current_policy_epoch";

pub(super) const META_CAPABILITY_EPOCH_KEY: &str = "current_capability_epoch";

/// Persisted locally-approved grant record stored inside `grants.sqlite`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostGrantRecord {
    pub grant_id: String,
    pub identity: ModuleIdentity,
    pub execution_context_scope: ExecutionContextScope,
    pub capabilities: Vec<CapabilitySpec>,
    pub policy_epoch: PolicyEpoch,
    pub capability_epoch: CapabilityEpoch,
    pub approved_at_unix_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at_unix_secs: Option<u64>,
}

impl HostGrantRecord {
    /// Convert this persisted host grant record into an `oms-contracts` [`CapabilityGrant`].
    pub fn to_capability_grant(&self) -> CapabilityGrant {
        CapabilityGrant {
            grant_id: self.grant_id.clone(),
            identity: self.identity.clone(),
            context_scope: self.execution_context_scope.clone(),
            capabilities: self.capabilities.clone(),
            policy_epoch: self.policy_epoch,
            capability_epoch: self.capability_epoch,
            expires_at_unix_ms: self.expires_at_unix_ms,
            revocable: true,
        }
    }
}

/// Result of [`HostGrantStore::is_authorized`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
#[expect(
    clippy::large_enum_variant,
    reason = "public API: callers in other crates match and move the unboxed grant record"
)]
pub enum GrantCheck {
    /// Explicitly authorized for this exact cryptographic identity, execution context,
    /// policy epoch, and requested capability subset.
    Authorized { grant: HostGrantRecord },
    /// Denied under RFC-0001 R21 / B5 (Scenario 14): grants exist for this exact artifact
    /// ONLY in other execution contexts (e.g. `UserGlobal` or another project) and MUST NOT
    /// transfer to `requested_context`.
    CrossContextGrantDenied {
        requested_context: ExecutionContextScope,
        granted_contexts: Vec<ExecutionContextScope>,
    },
    /// Denied because no valid active grant covers this identity, context, policy epoch,
    /// or requested capabilities.
    Denied {
        reason: String,
        missing_capabilities: Vec<CapabilitySpec>,
    },
}

impl GrantCheck {
    /// Returns `true` iff this check explicitly authorized execution.
    pub fn is_authorized(&self) -> bool {
        matches!(self, Self::Authorized { .. })
    }
}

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
        if db_path.as_os_str().is_empty() {
            return Err(StoreError::GrantStorePathUnsafe(
                "db_path must not be empty".to_owned(),
            ));
        }

        // Refuse placing grants.sqlite inside `.git` directories.
        for comp in db_path.components() {
            if comp.as_os_str().to_str().is_some_and(is_git_dir_name) {
                return Err(StoreError::GrantStorePathUnsafe(format!(
                    "refusing grant store inside .git directory: '{}'",
                    db_path.display()
                )));
            }
        }

        if let Ok(meta) = fs::symlink_metadata(&db_path) {
            if meta.file_type().is_symlink() {
                return Err(StoreError::GrantStorePathUnsafe(format!(
                    "refusing symlink grant store database '{}'",
                    db_path.display()
                )));
            }
            check_trusted(&db_path)?;
        }

        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                ensure_trusted_dir(parent)?;
            }
        }

        let conn = Connection::open(&db_path)?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA fullfsync = ON;
            PRAGMA checkpoint_fullfsync = ON;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;
            PRAGMA secure_delete = ON;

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

        private::restrict_existing(&db_path).map_err(|error| {
            StoreError::io(format!("chmod 0o600 '{}'", db_path.display()), error)
        })?;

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
        let db_canon = canonicalize(&self.db_path).unwrap_or_else(|_| self.db_path.clone());
        let proj_canon = canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf());
        if db_canon.starts_with(&proj_canon) {
            return Err(StoreError::GrantStorePathUnsafe(format!(
                "grant store '{}' must not reside inside project directory '{}'",
                db_canon.display(),
                proj_canon.display()
            )));
        }
        Ok(())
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
        let tx = conn.transaction()?;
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
        let tx = conn.transaction()?;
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
        let tx = conn.transaction()?;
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
        let mut stmt = tx.prepare(
            "
            UPDATE host_grants
               SET revoked_at = ?1
             WHERE module_id = ?2
               AND execution_context_key = ?3
               AND revoked_at IS NULL
            RETURNING grant_id,
                      store_trust_root_id,
                      publisher_id,
                      module_id,
                      version,
                      target_triple,
                      transport,
                      artifact_digest,
                      execution_context_json,
                      capability_grants_json,
                      policy_epoch,
                      capability_epoch,
                      approved_at,
                      expires_at_unix_ms,
                      revoked_at
            ",
        )?;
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

    /// Evaluate whether `identity` is explicitly authorized in `context` at `policy_epoch`
    /// for all `requested` capabilities (RFC-0001 §5.2, R21, B5, Scenario 14).
    ///
    /// - Requires an exact match on `(store_trust_root_id, publisher_id, module_id, version,
    ///   target_triple, transport, artifact_digest, execution_context_scope, policy_epoch)`.
    /// - A grant approved in `UserGlobal` or `Project("/a")` NEVER authorizes `Project("/b")`;
    ///   instead returns [`GrantCheck::CrossContextGrantDenied`].
    /// - Changing `store_trust_root_id`, `publisher_id`, or `artifact_digest` NEVER inherits
    ///   prior grants.
    pub fn is_authorized(
        &self,
        identity: &ModuleIdentity,
        context: &ExecutionContextScope,
        requested: &[CapabilitySpec],
        policy_epoch: PolicyEpoch,
    ) -> Result<GrantCheck, StoreError> {
        let context_key = execution_context_key(context);
        let now_ms = now_unix_ms();

        let conn = self.lock_conn();
        let maybe_record: Option<HostGrantRecord> = conn
            .query_row(
                "
                SELECT grant_id,
                       store_trust_root_id,
                       publisher_id,
                       module_id,
                       version,
                       target_triple,
                       transport,
                       artifact_digest,
                       execution_context_json,
                       capability_grants_json,
                       policy_epoch,
                       capability_epoch,
                       approved_at,
                       expires_at_unix_ms,
                       revoked_at
                  FROM host_grants
                 WHERE store_trust_root_id = ?1
                   AND publisher_id = ?2
                   AND module_id = ?3
                   AND artifact_digest = ?4
                   AND execution_context_key = ?5
                   AND revoked_at IS NULL
                ",
                params![
                    identity.store_trust_root_id.as_str(),
                    identity.publisher_id.as_str(),
                    identity.module_id.as_str(),
                    identity.artifact_digest.as_hex(),
                    context_key,
                ],
                decode_grant_row,
            )
            .optional()?
            .transpose()?;

        if let Some(record) = maybe_record {
            // Verify full cryptographic identity equality (no version/target/transport drift).
            if &record.identity != identity {
                return Ok(GrantCheck::Denied {
                    reason:
                        "module identity metadata (version/target/transport) does not match grant"
                            .to_owned(),
                    missing_capabilities: requested.to_vec(),
                });
            }

            if let Some(exp) = record.expires_at_unix_ms {
                if now_ms >= exp {
                    return Ok(GrantCheck::Denied {
                        reason: format!("grant '{}' expired at {exp}ms", record.grant_id),
                        missing_capabilities: requested.to_vec(),
                    });
                }
            }

            if record.policy_epoch != policy_epoch {
                return Ok(GrantCheck::Denied {
                    reason: format!(
                        "stale policy_epoch: grant bound to {}, current policy requires {}",
                        record.policy_epoch, policy_epoch
                    ),
                    missing_capabilities: requested.to_vec(),
                });
            }

            let missing: Vec<CapabilitySpec> = requested
                .iter()
                .filter(|req| !capability_is_satisfied_by(req, &record.capabilities))
                .cloned()
                .collect();

            if missing.is_empty() {
                return Ok(GrantCheck::Authorized { grant: record });
            }

            return Ok(GrantCheck::Denied {
                reason: format!(
                    "{} requested capability(ies) exceed local grant in this context",
                    missing.len()
                ),
                missing_capabilities: missing,
            });
        }

        // No grant in the requested context. Check whether grants exist for this exact
        // artifact in *other* contexts so we explicitly surface CrossContextGrantDenied (B5 / Scenario 14).
        let mut stmt = conn.prepare(
            "
            SELECT execution_context_json, expires_at_unix_ms
              FROM host_grants
             WHERE store_trust_root_id = ?1
               AND publisher_id = ?2
               AND module_id = ?3
               AND artifact_digest = ?4
               AND execution_context_key != ?5
               AND revoked_at IS NULL
             ORDER BY approved_at ASC
            ",
        )?;

        let mut other_contexts = Vec::new();
        let rows = stmt.query_map(
            params![
                identity.store_trust_root_id.as_str(),
                identity.publisher_id.as_str(),
                identity.module_id.as_str(),
                identity.artifact_digest.as_hex(),
                context_key,
            ],
            |row| {
                let ctx_json: String = row.get(0)?;
                let exp: Option<i64> = row.get(1)?;
                Ok((ctx_json, exp))
            },
        )?;

        for row in rows {
            let (ctx_json, exp) = row?;
            if let Some(exp_i64) = exp {
                if u64::try_from(exp_i64).is_ok_and(|exp_ms| now_ms >= exp_ms) {
                    continue;
                }
            }
            let scope: ExecutionContextScope = serde_json::from_str(&ctx_json)?;
            other_contexts.push(scope);
        }

        if !other_contexts.is_empty() {
            return Ok(GrantCheck::CrossContextGrantDenied {
                requested_context: context.clone(),
                granted_contexts: other_contexts,
            });
        }

        Ok(GrantCheck::Denied {
            reason: "no local host grant exists for this cryptographic module identity and context"
                .to_owned(),
            missing_capabilities: requested.to_vec(),
        })
    }

    /// Enforce authorization, converting [`GrantCheck::CrossContextGrantDenied`] into
    /// [`StoreError::CrossContextGrantDenied`] and [`GrantCheck::Denied`] into
    /// [`StoreError::GrantDenied`].
    pub fn require_authorized(
        &self,
        identity: &ModuleIdentity,
        context: &ExecutionContextScope,
        requested: &[CapabilitySpec],
        policy_epoch: PolicyEpoch,
    ) -> Result<HostGrantRecord, StoreError> {
        match self.is_authorized(identity, context, requested, policy_epoch)? {
            GrantCheck::Authorized { grant } => Ok(grant),
            GrantCheck::CrossContextGrantDenied {
                requested_context,
                granted_contexts,
            } => Err(StoreError::CrossContextGrantDenied {
                module_id: identity.module_id.as_str().to_owned(),
                requested_context: execution_context_key(&requested_context),
                granted_contexts: granted_contexts.iter().map(execution_context_key).collect(),
            }),
            GrantCheck::Denied { reason, .. } => Err(StoreError::GrantDenied {
                module_id: identity.module_id.as_str().to_owned(),
                reason,
            }),
        }
    }

    /// List all active (non-revoked) grants bound strictly to `context`.
    pub fn list_grants_for_context(
        &self,
        context: &ExecutionContextScope,
    ) -> Result<Vec<HostGrantRecord>, StoreError> {
        let context_key = execution_context_key(context);
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "
            SELECT grant_id,
                   store_trust_root_id,
                   publisher_id,
                   module_id,
                   version,
                   target_triple,
                   transport,
                   artifact_digest,
                   execution_context_json,
                   capability_grants_json,
                   policy_epoch,
                   capability_epoch,
                   approved_at,
                   expires_at_unix_ms,
                   revoked_at
              FROM host_grants
             WHERE execution_context_key = ?1
               AND revoked_at IS NULL
             ORDER BY module_id ASC, approved_at DESC
            ",
        )?;
        let rows = stmt.query_map(params![context_key], decode_grant_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// List all active (non-revoked) grants across all execution contexts.
    pub fn list_all_grants(&self) -> Result<Vec<HostGrantRecord>, StoreError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "
            SELECT grant_id,
                   store_trust_root_id,
                   publisher_id,
                   module_id,
                   version,
                   target_triple,
                   transport,
                   artifact_digest,
                   execution_context_json,
                   capability_grants_json,
                   policy_epoch,
                   capability_epoch,
                   approved_at,
                   expires_at_unix_ms,
                   revoked_at
              FROM host_grants
             WHERE revoked_at IS NULL
             ORDER BY execution_context_key ASC, module_id ASC
            ",
        )?;
        let rows = stmt.query_map([], decode_grant_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    fn lock_conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

fn decode_grant_row(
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

fn u64_to_sql_i64(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| {
        StoreError::InvalidStoreIndex(format!("integer {value} exceeds SQLite i64 range"))
    })
}

fn sql_i64_to_u64(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| {
        StoreError::InvalidStoreIndex(format!("negative integer {value} in grant store"))
    })
}
