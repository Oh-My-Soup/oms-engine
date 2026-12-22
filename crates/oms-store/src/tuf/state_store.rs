//! SQLite store for the last accepted role versions and cached artifacts (`tuf_state.sqlite`).

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use oms_contracts::{ArtifactDigest, StoreTrustRootId};
use oms_store_kernel::{
    Digest256, SnapshotMeta, StoreKernelError, TargetsMeta, TimestampMeta, TufVerifierState,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use super::{bootstrap::TufBootstrapRoot, roles::TufRootRole, signed_role::SignedTufRole};
use crate::{error::StoreError, private_database};

/// What this database is called in errors.
const SUBJECT: &str = "TUF state store";

/// Snapshot of persisted TUF trust state, monotonic high-water marks, and offline metadata cache
/// for a single `store_trust_root_id` inside [`TufStateStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedTufRepoState {
    pub store_trust_root_id: StoreTrustRootId,
    pub bootstrap_root: SignedTufRole<TufRootRole>,
    pub current_root: SignedTufRole<TufRootRole>,
    pub high_water_root: u64,
    pub high_water_timestamp: u64,
    pub high_water_snapshot: u64,
    pub high_water_targets: u64,
    pub cached_timestamp_json: Option<String>,
    pub cached_snapshot_json: Option<String>,
    pub cached_targets_json: Option<String>,
    pub updated_at_unix_secs: u64,
    /// Latest time at which a metadata chain was accepted. Expiry is never checked against an
    /// earlier time, so setting the clock back does not make expired metadata valid again.
    pub trusted_time_unix_secs: u64,
}

/// Persistent SQLite WAL state store (`tuf_state.sqlite`) storing independently bootstrapped
/// roots, rotated accepted roots, monotonic high-water versions (`root`, `timestamp`,
/// `snapshot`, `targets`), and cached verified metadata/artifacts for offline mode.
#[derive(Clone)]
pub struct TufStateStore {
    db_path: PathBuf,
    conn: Arc<Mutex<Connection>>,
}

impl std::fmt::Debug for TufStateStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TufStateStore")
            .field("db_path", &self.db_path)
            .finish_non_exhaustive()
    }
}

impl TufStateStore {
    /// Open or initialize `tuf_state.sqlite` in SQLite WAL mode (`0o600` file in `0o700` dir).
    pub fn open(db_path: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let db_path = db_path.into();
        let mut conn = private_database::open(&db_path, SUBJECT)?;
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS tuf_repository_state (
                store_trust_root_id TEXT PRIMARY KEY NOT NULL,
                bootstrap_root_json TEXT NOT NULL,
                current_root_json TEXT NOT NULL,
                high_water_root INTEGER NOT NULL,
                high_water_timestamp INTEGER NOT NULL,
                high_water_snapshot INTEGER NOT NULL,
                high_water_targets INTEGER NOT NULL,
                cached_timestamp_json TEXT,
                cached_snapshot_json TEXT,
                cached_targets_json TEXT,
                updated_at_unix_secs INTEGER NOT NULL,
                trusted_time_unix_secs INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS tuf_cached_artifacts (
                store_trust_root_id TEXT NOT NULL,
                artifact_digest TEXT NOT NULL,
                archive_bytes BLOB NOT NULL,
                cached_at_unix_secs INTEGER NOT NULL,
                PRIMARY KEY (store_trust_root_id, artifact_digest)
            );
            ",
        )?;
        add_trusted_time_column(&mut conn)?;

        Ok(Self {
            db_path,
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Verify that `tuf_state.sqlite` resides strictly outside `project_root`.
    pub fn assert_outside_project(&self, project_root: &Path) -> Result<(), StoreError> {
        private_database::ensure_outside_project(&self.db_path, project_root, SUBJECT)
    }

    /// Ensure `bootstrap` is durably recorded for `bootstrap.trust_root_id`.
    ///
    /// - On first bootstrap, validates the structure and signatures of `bootstrap` and
    ///   initializes high-water marks. An expired root is accepted here, because a newer root may
    ///   have replaced it. The client checks the expiry of the newest root.
    /// - On subsequent runs (including after restarts and `1.root -> N.root` rotations),
    ///   verifies that the configured `bootstrap` matches the originally bootstrapped root
    ///   while strictly preserving the rotated `current_root` and monotonic high-water marks.
    pub(super) fn ensure_bootstrapped(
        &self,
        bootstrap: &TufBootstrapRoot,
        now_unix_secs: u64,
    ) -> Result<PersistedTufRepoState, StoreError> {
        bootstrap.validate_structure_and_quorum()?;
        let existing = if let Some(existing) = self.load_state(&bootstrap.trust_root_id)? {
            existing
        } else {
            self.insert_first_state(bootstrap, now_unix_secs)?;
            self.load_state(&bootstrap.trust_root_id)?.ok_or_else(|| {
                StoreError::TufMetadataInvalid("persisted TUF bootstrap state missing".to_owned())
            })?
        };
        let existing_canon = existing.bootstrap_root.canonical_signed_bytes()?;
        let incoming_canon = bootstrap.signed_root.canonical_signed_bytes()?;
        if existing_canon != incoming_canon {
            return Err(StoreError::InvalidTrustRoot(format!(
                "configured bootstrap root for '{}' disagrees with persisted out-of-band bootstrap root",
                bootstrap.trust_root_id
            )));
        }
        Ok(existing)
    }

    /// Record `bootstrap` with empty high-water marks. Does nothing if another process did so
    /// since the caller looked.
    fn insert_first_state(
        &self,
        bootstrap: &TufBootstrapRoot,
        now_unix_secs: u64,
    ) -> Result<(), StoreError> {
        let initial_verifier = bootstrap.validate_at(0)?;
        let root_json = root_to_json(&bootstrap.signed_root)?;
        let hw_root = u64_to_sql_i64(initial_verifier.high_water_root())?;
        let updated_i64 = u64_to_sql_i64(now_unix_secs)?;

        self.lock_conn().execute(
            "
            INSERT INTO tuf_repository_state (
                store_trust_root_id,
                bootstrap_root_json,
                current_root_json,
                high_water_root,
                high_water_timestamp,
                high_water_snapshot,
                high_water_targets,
                cached_timestamp_json,
                cached_snapshot_json,
                cached_targets_json,
                updated_at_unix_secs
            ) VALUES (?1, ?2, ?3, ?4, 0, 0, 0, NULL, NULL, NULL, ?5)
            ON CONFLICT DO NOTHING
            ",
            params![
                bootstrap.trust_root_id.as_str(),
                root_json,
                root_json,
                hw_root,
                updated_i64,
            ],
        )?;
        Ok(())
    }

    /// Load the persisted TUF repository state for `trust_root_id`, if bootstrapped.
    pub fn load_state(
        &self,
        trust_root_id: &StoreTrustRootId,
    ) -> Result<Option<PersistedTufRepoState>, StoreError> {
        let conn = self.lock_conn();
        let row_opt = conn
            .query_row(
                "
                SELECT store_trust_root_id,
                       bootstrap_root_json,
                       current_root_json,
                       high_water_root,
                       high_water_timestamp,
                       high_water_snapshot,
                       high_water_targets,
                       cached_timestamp_json,
                       cached_snapshot_json,
                       cached_targets_json,
                       updated_at_unix_secs,
                       trusted_time_unix_secs
                  FROM tuf_repository_state
                 WHERE store_trust_root_id = ?1
                ",
                params![trust_root_id.as_str()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, i64>(6)?,
                        row.get::<_, Option<String>>(7)?,
                        row.get::<_, Option<String>>(8)?,
                        row.get::<_, Option<String>>(9)?,
                        row.get::<_, i64>(10)?,
                        row.get::<_, i64>(11)?,
                    ))
                },
            )
            .optional()?;

        let Some((
            root_id_str,
            bootstrap_json,
            current_json,
            hw_root,
            hw_ts,
            hw_snap,
            hw_targets,
            cached_ts,
            cached_snap,
            cached_targets,
            updated_at,
            trusted_time,
        )) = row_opt
        else {
            return Ok(None);
        };

        let store_trust_root_id = StoreTrustRootId::new(root_id_str)?;
        let bootstrap_root: SignedTufRole<TufRootRole> = serde_json::from_str(&bootstrap_json)?;
        let current_root: SignedTufRole<TufRootRole> = serde_json::from_str(&current_json)?;

        Ok(Some(PersistedTufRepoState {
            store_trust_root_id,
            bootstrap_root,
            current_root,
            high_water_root: sql_i64_to_u64(hw_root)?,
            high_water_timestamp: sql_i64_to_u64(hw_ts)?,
            high_water_snapshot: sql_i64_to_u64(hw_snap)?,
            high_water_targets: sql_i64_to_u64(hw_targets)?,
            cached_timestamp_json: cached_ts,
            cached_snapshot_json: cached_snap,
            cached_targets_json: cached_targets,
            updated_at_unix_secs: sql_i64_to_u64(updated_at)?,
            trusted_time_unix_secs: sql_i64_to_u64(trusted_time)?,
        }))
    }

    /// Reconstruct the Verus-verified [`oms_store_kernel::TufVerifierState`] directly from the
    /// persisted `current_root` and monotonic high-water marks `(high_water_root,
    /// high_water_timestamp, high_water_snapshot, high_water_targets)` so rollback across
    /// process restarts is impossible.
    pub(super) fn reconstruct_verifier_state(
        &self,
        trust_root_id: &StoreTrustRootId,
    ) -> Result<(TufVerifierState, SignedTufRole<TufRootRole>), StoreError> {
        let persisted = self.load_state(trust_root_id)?.ok_or_else(|| {
            StoreError::TufMetadataInvalid(format!(
                "TUF state store has no bootstrapped root for '{trust_root_id}'"
            ))
        })?;

        persisted.current_root.signed.validate()?;
        if persisted.current_root.signed.version != persisted.high_water_root {
            return Err(StoreError::TufMetadataInvalid(format!(
                "persisted current_root version {} disagrees with high_water_root {}",
                persisted.current_root.signed.version, persisted.high_water_root
            )));
        }

        let kernel_root = persisted.current_root.signed.to_kernel_root_meta();
        if kernel_root.expires_at == 0 {
            return Err(StoreError::StoreKernel(StoreKernelError::RootExpired));
        }

        // Seed TufVerifierState at logical epoch 0 (`0 < expires_at`) so persisted monotonic
        // high-water marks are restored even if previously cached role metadata has since expired;
        // every subsequent `verify_timestamp` / `verify_snapshot` / `verify_targets_and_activate`
        // enforces live `now_unix_secs < expires_at` and overwrites in-flight accepted metas.
        let mut verifier = TufVerifierState::bootstrap(kernel_root, 0)?;
        let threshold = persisted.current_root.signed.threshold;

        let hw_ts = persisted.high_water_timestamp;
        let hw_snap = persisted.high_water_snapshot;
        let hw_targets = persisted.high_water_targets;

        if (hw_snap > 0 && hw_ts == 0) || (hw_targets > 0 && hw_snap == 0) {
            return Err(StoreError::TufMetadataInvalid(format!(
                "inconsistent persisted TUF high-water tuple (ts={hw_ts}, snap={hw_snap}, targets={hw_targets})"
            )));
        }

        if hw_ts > 0 {
            let ts_seed = TimestampMeta {
                version: hw_ts,
                snapshot_version: hw_snap.max(1),
                expires_at: u64::MAX,
            };
            verifier.verify_timestamp(ts_seed, threshold, 0)?;
        }
        if hw_snap > 0 {
            let snap_seed = SnapshotMeta {
                version: hw_snap,
                targets_version: hw_targets.max(1),
                expires_at: u64::MAX,
            };
            verifier.verify_snapshot(snap_seed, threshold, 0)?;
        }
        if hw_targets > 0 {
            let targets_seed = TargetsMeta {
                version: hw_targets,
                expires_at: u64::MAX,
                target_digest: Digest256::zero(),
            };
            let _ = verifier.verify_targets_and_activate(
                targets_seed,
                Digest256::zero(),
                threshold,
                0,
            )?;
        }

        debug_assert_eq!(verifier.high_water_root(), persisted.high_water_root);
        debug_assert_eq!(verifier.high_water_timestamp(), hw_ts);
        debug_assert_eq!(verifier.high_water_snapshot(), hw_snap);
        debug_assert_eq!(verifier.high_water_targets(), hw_targets);

        Ok((verifier, persisted.current_root))
    }

    /// Durably record an accepted `N -> N+1` TUF root rotation verified by
    /// `TufVerifierState::apply_root_rotation`.
    ///
    /// Another process may walk the same rotations at the same time. A root that it recorded
    /// already is accepted, but never another root of the same version.
    pub(super) fn persist_rotated_root(
        &self,
        trust_root_id: &StoreTrustRootId,
        new_root: &SignedTufRole<TufRootRole>,
        now_unix_secs: u64,
    ) -> Result<(), StoreError> {
        let new_root_json = root_to_json(new_root)?;
        let new_version = new_root.signed.version;

        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (recorded_version, recorded_json): (i64, String) = tx.query_row(
            "SELECT high_water_root, current_root_json FROM tuf_repository_state
              WHERE store_trust_root_id = ?1",
            params![trust_root_id.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let recorded_version = sql_i64_to_u64(recorded_version)?;
        if new_version < recorded_version {
            // The caller goes on to newer roots. If it does not reach the recorded version,
            // `persist_verified_metadata` refuses its chain.
            return Ok(());
        }
        if new_version == recorded_version {
            let recorded: SignedTufRole<TufRootRole> = serde_json::from_str(&recorded_json)?;
            if recorded.signed == new_root.signed {
                return Ok(());
            }
            return Err(StoreError::StoreKernel(
                StoreKernelError::RootVersionMismatch,
            ));
        }

        tx.execute(
            "
            UPDATE tuf_repository_state
               SET current_root_json = ?1,
                   high_water_root = ?2,
                   updated_at_unix_secs = ?3
             WHERE store_trust_root_id = ?4
            ",
            params![
                new_root_json,
                u64_to_sql_i64(new_version)?,
                u64_to_sql_i64(now_unix_secs)?,
                trust_root_id.as_str(),
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Atomically persist monotonic high-water marks and exact verified raw JSON documents
    /// (`timestamp.json`, `snapshot.json`, `targets.json`) after full TUF verification succeeds.
    pub(super) fn persist_verified_metadata(
        &self,
        trust_root_id: &StoreTrustRootId,
        verifier: &TufVerifierState,
        timestamp_raw_json: &str,
        snapshot_raw_json: &str,
        targets_raw_json: &str,
        now_unix_secs: u64,
    ) -> Result<(), StoreError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let (cur_root, cur_ts, cur_snap, cur_targets): (i64, i64, i64, i64) = tx.query_row(
            "
            SELECT high_water_root,
                   high_water_timestamp,
                   high_water_snapshot,
                   high_water_targets
              FROM tuf_repository_state
             WHERE store_trust_root_id = ?1
            ",
            params![trust_root_id.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )?;

        let new_root = verifier.high_water_root();
        let new_ts = verifier.high_water_timestamp();
        let new_snap = verifier.high_water_snapshot();
        let new_targets = verifier.high_water_targets();

        if new_root < sql_i64_to_u64(cur_root)? {
            return Err(StoreError::StoreKernel(
                StoreKernelError::RootVersionMismatch,
            ));
        }
        if new_ts < sql_i64_to_u64(cur_ts)? {
            return Err(StoreError::StoreKernel(StoreKernelError::TimestampRollback));
        }
        if new_snap < sql_i64_to_u64(cur_snap)? {
            return Err(StoreError::StoreKernel(StoreKernelError::SnapshotRollback));
        }
        if new_targets < sql_i64_to_u64(cur_targets)? {
            return Err(StoreError::StoreKernel(StoreKernelError::TargetsRollback));
        }

        tx.execute(
            "
            UPDATE tuf_repository_state
               SET high_water_root = ?1,
                   high_water_timestamp = ?2,
                   high_water_snapshot = ?3,
                   high_water_targets = ?4,
                   cached_timestamp_json = ?5,
                   cached_snapshot_json = ?6,
                   cached_targets_json = ?7,
                   updated_at_unix_secs = ?8,
                   trusted_time_unix_secs = MAX(trusted_time_unix_secs, ?8)
             WHERE store_trust_root_id = ?9
            ",
            params![
                u64_to_sql_i64(new_root)?,
                u64_to_sql_i64(new_ts)?,
                u64_to_sql_i64(new_snap)?,
                u64_to_sql_i64(new_targets)?,
                timestamp_raw_json,
                snapshot_raw_json,
                targets_raw_json,
                u64_to_sql_i64(now_unix_secs)?,
                trust_root_id.as_str(),
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Record that a cached metadata chain was accepted at `now_unix_secs`. An earlier time than
    /// the recorded one changes nothing.
    pub(super) fn record_trusted_time(
        &self,
        trust_root_id: &StoreTrustRootId,
        now_unix_secs: u64,
    ) -> Result<(), StoreError> {
        self.lock_conn().execute(
            "
            UPDATE tuf_repository_state
               SET trusted_time_unix_secs = MAX(trusted_time_unix_secs, ?1)
             WHERE store_trust_root_id = ?2
            ",
            params![u64_to_sql_i64(now_unix_secs)?, trust_root_id.as_str()],
        )?;
        Ok(())
    }

    /// Cache a digest-verified `.tar.gz` artifact inside `tuf_state.sqlite` so explicit
    /// `offline: true` mode can install & re-verify digests with zero network access.
    pub(super) fn cache_verified_artifact(
        &self,
        trust_root_id: &StoreTrustRootId,
        artifact_digest: &ArtifactDigest,
        archive_bytes: &[u8],
        now_unix_secs: u64,
    ) -> Result<(), StoreError> {
        let actual = ArtifactDigest::sha256_of(archive_bytes);
        if &actual != artifact_digest {
            return Err(StoreError::StoreKernel(
                StoreKernelError::ArtifactDigestMismatch,
            ));
        }
        let conn = self.lock_conn();
        conn.execute(
            "
            INSERT OR REPLACE INTO tuf_cached_artifacts (
                store_trust_root_id,
                artifact_digest,
                archive_bytes,
                cached_at_unix_secs
            ) VALUES (?1, ?2, ?3, ?4)
            ",
            params![
                trust_root_id.as_str(),
                artifact_digest.as_hex(),
                archive_bytes,
                u64_to_sql_i64(now_unix_secs)?,
            ],
        )?;
        Ok(())
    }

    /// Load a cached `.tar.gz` artifact for `(trust_root_id, artifact_digest)` during offline mode.
    pub(super) fn load_cached_artifact(
        &self,
        trust_root_id: &StoreTrustRootId,
        artifact_digest: &ArtifactDigest,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let conn = self.lock_conn();
        let bytes_opt = conn
            .query_row(
                "
                SELECT archive_bytes
                  FROM tuf_cached_artifacts
                 WHERE store_trust_root_id = ?1
                   AND artifact_digest = ?2
                ",
                params![trust_root_id.as_str(), artifact_digest.as_hex()],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        Ok(bytes_opt)
    }

    fn lock_conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Add the column to a database of an older version. The last update of an accepted chain is the
/// latest time that such a database knows.
fn add_trusted_time_column(conn: &mut Connection) -> Result<(), StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let is_present: bool = tx.query_row(
        "SELECT EXISTS (
             SELECT 1 FROM pragma_table_info('tuf_repository_state')
              WHERE name = 'trusted_time_unix_secs'
         )",
        [],
        |row| row.get(0),
    )?;
    if !is_present {
        tx.execute_batch(
            "
            ALTER TABLE tuf_repository_state
                ADD COLUMN trusted_time_unix_secs INTEGER NOT NULL DEFAULT 0;
            UPDATE tuf_repository_state
               SET trusted_time_unix_secs = updated_at_unix_secs
             WHERE high_water_timestamp > 0;
            ",
        )?;
    }
    tx.commit()?;
    Ok(())
}

fn root_to_json(root: &SignedTufRole<TufRootRole>) -> Result<String, StoreError> {
    String::from_utf8(root.to_pretty_json_bytes()?)
        .map_err(|error| StoreError::TufMetadataInvalid(format!("UTF-8 error: {error}")))
}

fn u64_to_sql_i64(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| {
        StoreError::TufMetadataInvalid(format!("integer {value} exceeds SQLite i64 range"))
    })
}

fn sql_i64_to_u64(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| {
        StoreError::TufMetadataInvalid(format!("negative integer {value} in TUF state store"))
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use tempfile::TempDir;

    use super::*;
    use crate::tuf::TufSigningKey;

    fn signed_root(key: &TufSigningKey, version: u64, expires_at: u64) -> TufBootstrapRoot {
        let trust_root_id = StoreTrustRootId::new("root").unwrap();
        let root = TufRootRole::new(
            trust_root_id.clone(),
            version,
            1,
            expires_at,
            BTreeMap::from([key.public_key_entry()]),
        );
        TufBootstrapRoot {
            trust_root_id,
            signed_root: SignedTufRole::sign(root, &[key]).unwrap(),
        }
    }

    #[test]
    fn two_processes_can_record_the_same_roots() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("tuf_state.sqlite");
        let one = TufStateStore::open(&db_path).unwrap();
        let other = TufStateStore::open(&db_path).unwrap();
        let key = TufSigningKey::generate(1);

        // Both saw an empty store.
        let first = signed_root(&key, 1, 100);
        one.insert_first_state(&first, 10).unwrap();
        other.insert_first_state(&first, 10).unwrap();
        other.ensure_bootstrapped(&first, 10).unwrap();

        // Both walk to the third root, one after the other.
        let id = &first.trust_root_id;
        let second = signed_root(&key, 2, 200).signed_root;
        let third = signed_root(&key, 3, 300).signed_root;
        for store in [&one, &other] {
            store.persist_rotated_root(id, &second, 10).unwrap();
            store.persist_rotated_root(id, &third, 10).unwrap();
        }
        let state = one.load_state(id).unwrap().unwrap();
        assert_eq!(state.high_water_root, 3);
        assert_eq!(state.current_root, third);

        // A different third root is refused.
        let forged = signed_root(&key, 3, 999).signed_root;
        assert!(matches!(
            other.persist_rotated_root(id, &forged, 10),
            Err(StoreError::StoreKernel(
                StoreKernelError::RootVersionMismatch
            ))
        ));
    }

    #[test]
    fn a_database_without_the_trusted_time_is_migrated() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("tuf_state.sqlite");
        Connection::open(&db_path)
            .unwrap()
            .execute_batch(
                "
                CREATE TABLE tuf_repository_state (
                    store_trust_root_id TEXT PRIMARY KEY NOT NULL,
                    bootstrap_root_json TEXT NOT NULL,
                    current_root_json TEXT NOT NULL,
                    high_water_root INTEGER NOT NULL,
                    high_water_timestamp INTEGER NOT NULL,
                    high_water_snapshot INTEGER NOT NULL,
                    high_water_targets INTEGER NOT NULL,
                    cached_timestamp_json TEXT,
                    cached_snapshot_json TEXT,
                    cached_targets_json TEXT,
                    updated_at_unix_secs INTEGER NOT NULL
                );
                INSERT INTO tuf_repository_state VALUES
                    ('accepted', '{}', '{}', 1, 4, 4, 4, NULL, NULL, NULL, 77),
                    ('new', '{}', '{}', 1, 0, 0, 0, NULL, NULL, NULL, 88);
                ",
            )
            .unwrap();

        // Opening twice must work too.
        TufStateStore::open(&db_path).unwrap();
        let store = TufStateStore::open(&db_path).unwrap();
        let trusted_time = |id: &str| -> i64 {
            store
                .lock_conn()
                .query_row(
                    "SELECT trusted_time_unix_secs FROM tuf_repository_state
                      WHERE store_trust_root_id = ?1",
                    params![id],
                    |row| row.get(0),
                )
                .unwrap()
        };
        assert_eq!(trusted_time("accepted"), 77);
        assert_eq!(trusted_time("new"), 0);
    }
}
