//! `LocalMemorySystem` — Local SQLite-backed implementation of `oms_sdk::MemorySystem`
//! scoped per [`ExecutionContextScope`] (RFC-0001 §4.4 Slot 2).

mod database;
mod maintenance;
mod project_move;
mod retention;

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use database::{
    configure_and_init, harden_sqlite_db_files, prepare_private_sqlite_file, sqlite_err,
    truncate_wal,
};
pub(crate) use maintenance::Phase2NoteIdentity;
pub use maintenance::{MemoryDiagnosticsReport, MemoryIndexRebuildReport, MemoryMaintenanceStats};
use oms_contracts::{
    ArtifactDigest, BlobRef, BranchId, ContentDigest, ExecutionContextScope, ModuleId,
    ModuleIdentity, ModuleTransport, PromptContribution, PromptRegion, PublisherId,
    RetentionRecord, SessionId, StoreTrustRootId, TargetTriple, TrustClass,
};
use oms_platform_user::private;
use oms_sdk::{MemorySystem, SdkError};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// A locally stored memory note scoped to an [`ExecutionContextScope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryNote {
    pub scope: ExecutionContextScope,
    pub key: String,
    pub content: String,
    pub placement: PromptRegion,
    pub priority: i32,
    pub content_digest: ContentDigest,
    pub blob_ref: BlobRef,
    pub created_at_unix_ms: u64,
    pub updated_at_unix_ms: u64,
}

/// Local SQLite-backed retrieval memory and retention backend implementing [`MemorySystem`].
///
/// Cloning shares the same underlying guarded SQLite connection.
#[derive(Clone)]
pub struct LocalMemorySystem {
    conn: Arc<Mutex<Connection>>,
    identity: ModuleIdentity,
    trust_class: TrustClass,
}

impl std::fmt::Debug for LocalMemorySystem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalMemorySystem")
            .field("module_id", &self.identity.module_id)
            .field("trust_class", &self.trust_class)
            .finish_non_exhaustive()
    }
}

impl LocalMemorySystem {
    /// Deterministic default [`ModuleIdentity`] for the built-in `oms-memory-local` module.
    #[expect(
        clippy::expect_used,
        reason = "constant non-empty identifiers always pass validation"
    )]
    pub fn default_module_identity() -> ModuleIdentity {
        ModuleIdentity {
            store_trust_root_id: StoreTrustRootId::new("local-builtin")
                .expect("static StoreTrustRootId"),
            publisher_id: PublisherId::new("oms-core").expect("static PublisherId"),
            module_id: ModuleId::new("oms-memory-local").expect("static ModuleId"),
            version: Version::new(0, 1, 0),
            target_triple: TargetTriple::new("host").expect("static TargetTriple"),
            transport: ModuleTransport::StaticRust,
            artifact_digest: ArtifactDigest::sha256_of(b"oms-memory-local:0.1.0"),
        }
    }

    /// Open (or create) a file-backed SQLite WAL `LocalMemorySystem`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, SdkError> {
        Self::open_with_identity(
            path,
            Self::default_module_identity(),
            TrustClass::TrustedStatic,
        )
    }

    /// Open a file-backed `LocalMemorySystem` with an explicit [`ModuleIdentity`] and [`TrustClass`].
    ///
    /// Only this user can open the database file, and symlinked paths or parent directories are
    /// refused fail-closed with [`SdkError::CapabilityDenied`].
    pub fn open_with_identity(
        path: impl AsRef<Path>,
        identity: ModuleIdentity,
        trust_class: TrustClass,
    ) -> Result<Self, SdkError> {
        let path = path.as_ref();
        ensure_non_symlink_parent_dir(path)?;
        prepare_private_sqlite_file(path)?;

        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(sqlite_err)?;

        configure_and_init(&conn, true)?;
        harden_sqlite_db_files(path)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            identity,
            trust_class,
        })
    }

    /// Open an isolated in-memory `LocalMemorySystem` for tests and ephemeral runs.
    pub fn open_in_memory() -> Result<Self, SdkError> {
        Self::open_in_memory_with_identity(
            Self::default_module_identity(),
            TrustClass::TrustedStatic,
        )
    }

    /// Open an in-memory `LocalMemorySystem` with a custom [`ModuleIdentity`] and [`TrustClass`].
    pub fn open_in_memory_with_identity(
        identity: ModuleIdentity,
        trust_class: TrustClass,
    ) -> Result<Self, SdkError> {
        let conn = Connection::open_in_memory().map_err(sqlite_err)?;
        configure_and_init(&conn, false)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            identity,
            trust_class,
        })
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, SdkError> {
        self.conn
            .lock()
            .map_err(|_| SdkError::Internal("memory sqlite connection mutex poisoned".to_owned()))
    }

    /// Add a new note to `scope` with default placement (`PromptRegion::SessionStartMemory`)
    /// and priority `0`. Fails with [`SdkError::FenceConflict`] if `(scope, key)` already exists.
    pub fn add_note(
        &self,
        scope: &ExecutionContextScope,
        key: impl AsRef<str>,
        content: impl AsRef<str>,
    ) -> Result<MemoryNote, SdkError> {
        self.add_note_with_options(scope, key, content, PromptRegion::SessionStartMemory, 0)
    }

    /// Add a new note with explicit requested [`PromptRegion`] placement and `priority`.
    pub fn add_note_with_options(
        &self,
        scope: &ExecutionContextScope,
        key: impl AsRef<str>,
        content: impl AsRef<str>,
        placement: PromptRegion,
        priority: i32,
    ) -> Result<MemoryNote, SdkError> {
        let key = key.as_ref();
        if key.is_empty() {
            return Err(SdkError::InvalidArgument(
                "memory note key must not be empty".to_owned(),
            ));
        }
        let content = content.as_ref();
        let skey = scope_key(scope);
        let scope_json = serde_json::to_string(scope)
            .map_err(|error| SdkError::Internal(format!("failed to serialize scope: {error}")))?;
        let digest = ContentDigest::sha256_of(content.as_bytes());
        let blob_ref = BlobRef::new(format!("blob:sha256:{}", digest.as_hex()))?;
        let now = now_unix_ms();
        let now_i64 = u64_to_i64(now, "timestamp")?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM memory_notes WHERE scope_key = ?1 AND note_key = ?2",
                params![skey, key],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        if exists.is_some() {
            return Err(SdkError::FenceConflict(format!(
                "memory note `{key}` already exists in scope `{skey}`"
            )));
        }

        tx.execute(
            "INSERT OR IGNORE INTO note_blobs (blob_ref, sha256_hex, bytes) VALUES (?1, ?2, ?3)",
            params![blob_ref.as_str(), digest.as_hex(), content.as_bytes()],
        )
        .map_err(sqlite_err)?;

        tx.execute(
            "INSERT INTO memory_notes
                (scope_key, note_key, scope_json, content, placement, priority, content_digest, blob_ref, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                skey,
                key,
                scope_json,
                content,
                region_to_db(placement),
                i64::from(priority),
                digest.as_hex(),
                blob_ref.as_str(),
                now_i64,
                now_i64
            ],
        )
        .map_err(sqlite_err)?;

        tx.execute(
            "DELETE FROM deleted_scopes WHERE scope_key = ?1",
            params![skey],
        )
        .map_err(sqlite_err)?;

        let _indexed = maintenance::index_note_tx(&tx, &skey, key, content)?;

        tx.commit().map_err(sqlite_err)?;

        Ok(MemoryNote {
            scope: scope.clone(),
            key: key.to_owned(),
            content: content.to_owned(),
            placement,
            priority,
            content_digest: digest,
            blob_ref,
            created_at_unix_ms: now,
            updated_at_unix_ms: now,
        })
    }

    /// Update an existing note's content in `scope`, replacing its stored blob digest and
    /// pruning any unreferenced old blob.
    pub fn update_note(
        &self,
        scope: &ExecutionContextScope,
        key: impl AsRef<str>,
        new_content: impl AsRef<str>,
    ) -> Result<MemoryNote, SdkError> {
        let key = key.as_ref();
        let new_content = new_content.as_ref();
        let skey = scope_key(scope);
        let new_digest = ContentDigest::sha256_of(new_content.as_bytes());
        let new_blob_ref = BlobRef::new(format!("blob:sha256:{}", new_digest.as_hex()))?;
        let now = now_unix_ms();
        let now_i64 = u64_to_i64(now, "updated_at")?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let existing: Option<(String, i64, i64)> = tx
            .query_row(
                "SELECT placement, priority, created_at
                 FROM memory_notes WHERE scope_key = ?1 AND note_key = ?2",
                params![skey, key],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(sqlite_err)?;

        let (placement_str, priority_i64, created_i64) = existing.ok_or_else(|| {
            SdkError::NotFound(format!("memory note `{key}` not found in scope `{skey}`"))
        })?;

        let placement = region_from_db(&placement_str)?;
        let priority = i32::try_from(priority_i64)
            .map_err(|_| SdkError::Internal(format!("corrupt priority: {priority_i64}")))?;
        let created_at = i64_to_u64(created_i64, "created_at")?;

        tx.execute(
            "INSERT OR IGNORE INTO note_blobs (blob_ref, sha256_hex, bytes) VALUES (?1, ?2, ?3)",
            params![
                new_blob_ref.as_str(),
                new_digest.as_hex(),
                new_content.as_bytes()
            ],
        )
        .map_err(sqlite_err)?;

        tx.execute(
            "UPDATE memory_notes
             SET content = ?1, content_digest = ?2, blob_ref = ?3, updated_at = ?4
             WHERE scope_key = ?5 AND note_key = ?6",
            params![
                new_content,
                new_digest.as_hex(),
                new_blob_ref.as_str(),
                now_i64,
                skey,
                key
            ],
        )
        .map_err(sqlite_err)?;

        let _indexed = maintenance::index_note_tx(&tx, &skey, key, new_content)?;

        prune_orphaned_blobs_tx(&tx)?;
        tx.commit().map_err(sqlite_err)?;

        Ok(MemoryNote {
            scope: scope.clone(),
            key: key.to_owned(),
            content: new_content.to_owned(),
            placement,
            priority,
            content_digest: new_digest,
            blob_ref: new_blob_ref,
            created_at_unix_ms: created_at,
            updated_at_unix_ms: now,
        })
    }

    /// Delete a single note from `scope`, pruning orphaned blobs.
    pub fn delete_note(
        &self,
        scope: &ExecutionContextScope,
        key: impl AsRef<str>,
    ) -> Result<bool, SdkError> {
        let skey = scope_key(scope);
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let deleted = tx
            .execute(
                "DELETE FROM memory_notes WHERE scope_key = ?1 AND note_key = ?2",
                params![skey, key.as_ref()],
            )
            .map_err(sqlite_err)?;

        maintenance::remove_note_index_tx(&tx, &skey, key.as_ref())?;
        prune_orphaned_blobs_tx(&tx)?;
        tx.commit().map_err(sqlite_err)?;
        Ok(deleted > 0)
    }

    /// List all notes in `scope`, ordered deterministically by `(priority DESC, note_key ASC)`.
    pub fn list_notes(&self, scope: &ExecutionContextScope) -> Result<Vec<MemoryNote>, SdkError> {
        let skey = scope_key(scope);
        let conn = self.lock_conn()?;
        load_notes_conn(&conn, &skey, None)
    }

    /// Load the raw content bytes for a contribution [`BlobRef`] produced by this memory store,
    /// verifying its SHA-256 digest before returning.
    pub fn load_contribution_bytes(&self, blob_ref: &BlobRef) -> Result<Vec<u8>, SdkError> {
        let conn = self.lock_conn()?;
        let row: Option<(String, Vec<u8>)> = conn
            .query_row(
                "SELECT sha256_hex, bytes FROM note_blobs WHERE blob_ref = ?1",
                params![blob_ref.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(sqlite_err)?;

        let (stored_hex, bytes) =
            row.ok_or_else(|| SdkError::NotFound(format!("memory blob `{blob_ref}` not found")))?;

        let actual_hex = hex::encode(Sha256::digest(&bytes));
        if actual_hex != stored_hex || blob_ref.as_str() != format!("blob:sha256:{actual_hex}") {
            return Err(SdkError::Internal(format!(
                "memory blob integrity check failed for `{blob_ref}`"
            )));
        }
        Ok(bytes)
    }

    /// Check whether a scope has been explicitly deleted via [`MemorySystem::delete_scope`].
    pub fn is_scope_deleted(&self, scope: &ExecutionContextScope) -> Result<bool, SdkError> {
        let skey = scope_key(scope);
        let conn = self.lock_conn()?;
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM deleted_scopes WHERE scope_key = ?1",
                params![skey],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        Ok(found.is_some())
    }

    /// Return all scopes currently recorded as deleted (for deletion-override replay checks).
    pub fn deleted_scopes(&self) -> Result<Vec<ExecutionContextScope>, SdkError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare("SELECT scope_json FROM deleted_scopes ORDER BY scope_key ASC")
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(sqlite_err)?;
        let mut out = Vec::new();
        for row in rows {
            let json = row.map_err(sqlite_err)?;
            let scope: ExecutionContextScope = serde_json::from_str(&json).map_err(|error| {
                SdkError::Internal(format!("corrupt deleted scope_json: {error}"))
            })?;
            out.push(scope);
        }
        Ok(out)
    }

    fn retrieve_contributions_sync(
        &self,
        _session_id: SessionId,
        _branch_id: BranchId,
        query: &str,
        scope: &ExecutionContextScope,
    ) -> Result<Vec<PromptContribution>, SdkError> {
        let notes = self.list_notes(scope)?;
        let query_tokens: Vec<String> = query
            .split_whitespace()
            .map(str::to_ascii_lowercase)
            .filter(|token| token.len() >= 2)
            .collect();

        let mut contributions = Vec::new();
        for note in notes {
            if note.placement == PromptRegion::TurnLocalRecall && !query_tokens.is_empty() {
                let haystack_key = note.key.to_ascii_lowercase();
                let haystack_content = note.content.to_ascii_lowercase();
                let matched = query_tokens
                    .iter()
                    .any(|tok| haystack_key.contains(tok) || haystack_content.contains(tok));
                if !matched {
                    continue;
                }
            }

            contributions.push(PromptContribution {
                module_identity: self.identity.clone(),
                contribution_id: format!("note:{}", note.key),
                placement: note.placement,
                trust_class: self.trust_class,
                priority: note.priority,
                scope: note.scope.clone(),
                content_ref: note.blob_ref.clone(),
                estimated_cost: u64::try_from(note.content.len()).unwrap_or(u64::MAX),
                provenance: format!("local_memory:{}:{}", scope_key(&note.scope), note.key),
            });
        }
        Ok(contributions)
    }

    fn delete_scope_sync(&self, scope: &ExecutionContextScope) -> Result<(), SdkError> {
        let skey = scope_key(scope);
        let scope_json = serde_json::to_string(scope)
            .map_err(|error| SdkError::Internal(format!("failed to serialize scope: {error}")))?;
        let deleted_at_i64 = u64_to_i64(now_unix_ms(), "deleted_at")?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        // Cover any retained exchange timestamps already persisted in this scope (e.g. a rapid
        // post-erasure turn stamped at `erased_at + 1` within the same wall-clock millisecond).
        let max_scope_created: Option<i64> = tx
            .query_row(
                "SELECT MAX(MAX(retained_at, COALESCE(CAST(json_extract(record_json, '$.created_at_unix_ms') AS INTEGER), 0)))
                 FROM retained_exchanges WHERE scope_key = ?1",
                params![skey],
                |row| row.get(0),
            )
            .map_err(sqlite_err)?;
        let mut deleted_at_i64 = deleted_at_i64.max(max_scope_created.unwrap_or(0));

        tx.execute(
            "DELETE FROM memory_notes WHERE scope_key = ?1",
            params![skey],
        )
        .map_err(sqlite_err)?;
        tx.execute(
            "DELETE FROM retained_exchanges WHERE scope_key = ?1",
            params![skey],
        )
        .map_err(sqlite_err)?;

        if let ExecutionContextScope::Session {
            session_id,
            branch_id,
        } = scope
        {
            let sid_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
            let bid_i64 = u64_to_i64(branch_id.as_u64(), "branch_id")?;
            let max_session_created: Option<i64> = tx
                .query_row(
                    "SELECT MAX(MAX(retained_at, COALESCE(CAST(json_extract(record_json, '$.created_at_unix_ms') AS INTEGER), 0)))
                     FROM retained_exchanges WHERE session_id = ?1 AND branch_id = ?2",
                    params![sid_i64, bid_i64],
                    |row| row.get(0),
                )
                .map_err(sqlite_err)?;
            deleted_at_i64 = deleted_at_i64.max(max_session_created.unwrap_or(0));
            tx.execute(
                "DELETE FROM retained_exchanges WHERE session_id = ?1 AND branch_id = ?2",
                params![sid_i64, bid_i64],
            )
            .map_err(sqlite_err)?;
            tx.execute(
                "DELETE FROM memory_rollouts WHERE session_id = ?1 AND branch_id = ?2",
                params![sid_i64, bid_i64],
            )
            .map_err(sqlite_err)?;
        }

        tx.execute(
            "INSERT INTO deleted_scopes (scope_key, scope_json, deleted_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(scope_key) DO UPDATE
                 SET deleted_at = MAX(deleted_scopes.deleted_at, excluded.deleted_at)",
            params![skey, scope_json, deleted_at_i64],
        )
        .map_err(sqlite_err)?;
        // The clock can have been set back since the last deletion, which must stay in force.
        // Advance `erasure_gen` monotonically so even same-millisecond repeated erasures are
        // detected by in-flight async Phase 2 consolidation checks.
        tx.execute(
            "INSERT INTO scope_erasures (scope_key, erased_at, erasure_gen) VALUES (?1, ?2, 1)
             ON CONFLICT(scope_key) DO UPDATE
                 SET erased_at = MAX(scope_erasures.erased_at, excluded.erased_at),
                     erasure_gen = scope_erasures.erasure_gen + 1",
            params![skey, deleted_at_i64],
        )
        .map_err(sqlite_err)?;

        maintenance::remove_scope_index_tx(&tx, &skey)?;
        prune_orphaned_blobs_tx(&tx)?;

        tx.commit().map_err(sqlite_err)?;
        truncate_wal(&conn)
    }
}

#[async_trait]
impl MemorySystem for LocalMemorySystem {
    fn module_identity(&self) -> &ModuleIdentity {
        &self.identity
    }

    async fn retrieve_contributions(
        &self,
        session_id: SessionId,
        branch_id: BranchId,
        query: &str,
        scope: &ExecutionContextScope,
    ) -> Result<Vec<PromptContribution>, SdkError> {
        let mem = self.clone();
        let query = query.to_owned();
        let scope = scope.clone();
        tokio::task::spawn_blocking(move || {
            mem.retrieve_contributions_sync(session_id, branch_id, &query, &scope)
        })
        .await
        .map_err(|error| SdkError::Internal(format!("memory blocking task failed: {error}")))?
    }

    async fn retain_exchange(
        &self,
        record: RetentionRecord,
        payload: &[u8],
        scope: &ExecutionContextScope,
    ) -> Result<(), SdkError> {
        let mem = self.clone();
        let payload = payload.to_vec();
        let scope = scope.clone();
        tokio::task::spawn_blocking(move || mem.retain_exchange_sync(&record, &payload, &scope))
            .await
            .map_err(|error| SdkError::Internal(format!("memory blocking task failed: {error}")))?
    }

    async fn delete_scope(&self, scope: &ExecutionContextScope) -> Result<(), SdkError> {
        let mem = self.clone();
        let scope = scope.clone();
        tokio::task::spawn_blocking(move || mem.delete_scope_sync(&scope))
            .await
            .map_err(|error| SdkError::Internal(format!("memory blocking task failed: {error}")))?
    }
}

/// Canonical deterministic scope key string for [`ExecutionContextScope`].
pub fn scope_key(scope: &ExecutionContextScope) -> String {
    scope.scope_key()
}

/// Reject symlinked parent directories (including trailing `/` or `/.` segments on POSIX) even
/// when `parent.is_dir()` would follow the symlink, and create missing private parent directories.
fn ensure_non_symlink_parent_dir(path: &Path) -> Result<(), SdkError> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    let inspect_parent: PathBuf = parent.components().collect();
    if inspect_parent.as_os_str().is_empty() {
        return Ok(());
    }

    match std::fs::symlink_metadata(&inspect_parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SdkError::CapabilityDenied(format!(
                    "refusing SQLite database inside symlinked directory `{}`",
                    parent.display()
                )));
            }
            if !meta.is_dir() {
                return Err(SdkError::CapabilityDenied(format!(
                    "SQLite database parent `{}` is not a directory",
                    parent.display()
                )));
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            for ancestor in inspect_parent.ancestors().skip(1) {
                if ancestor.as_os_str().is_empty() {
                    break;
                }
                #[cfg(target_os = "macos")]
                if matches!(ancestor.to_str(), Some("/tmp" | "/var" | "/etc")) {
                    continue;
                }
                match std::fs::symlink_metadata(ancestor) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(SdkError::CapabilityDenied(format!(
                                "refusing SQLite database inside symlinked ancestor directory `{}`",
                                ancestor.display()
                            )));
                        }
                        if !meta.is_dir() {
                            return Err(SdkError::CapabilityDenied(format!(
                                "SQLite database ancestor `{}` is not a directory",
                                ancestor.display()
                            )));
                        }
                        break;
                    }
                    Err(anc_err) if anc_err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(anc_err) => {
                        return Err(SdkError::Internal(format!(
                            "failed to stat ancestor directory `{}`: {anc_err}",
                            ancestor.display()
                        )));
                    }
                }
            }
            private::create_dir_all(&inspect_parent).map_err(|error| {
                SdkError::Internal(format!(
                    "failed to create parent directory `{}`: {error}",
                    parent.display()
                ))
            })
        }
        Err(error) => Err(SdkError::Internal(format!(
            "failed to stat parent directory `{}`: {error}",
            parent.display()
        ))),
    }
}

pub(super) fn load_notes_conn(
    conn: &Connection,
    skey: &str,
    limit: Option<usize>,
) -> Result<Vec<MemoryNote>, SdkError> {
    let limit_i64 = limit.map_or(-1i64, |val| i64::try_from(val).unwrap_or(i64::MAX));
    let mut stmt = conn
        .prepare(
            "SELECT scope_json, note_key, content, placement, priority, content_digest, blob_ref, created_at, updated_at
             FROM memory_notes
             WHERE scope_key = ?1
             ORDER BY priority DESC, note_key ASC
             LIMIT ?2",
        )
        .map_err(sqlite_err)?;

    let rows = stmt
        .query_map(params![skey, limit_i64], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, i64>(7)?,
                row.get::<_, i64>(8)?,
            ))
        })
        .map_err(sqlite_err)?;

    let mut notes = Vec::new();
    for row in rows {
        let (
            scope_json,
            key,
            content,
            placement_str,
            priority_i64,
            digest_hex,
            blob_ref_str,
            created_i64,
            updated_i64,
        ) = row.map_err(sqlite_err)?;
        notes.push(MemoryNote {
            scope: serde_json::from_str(&scope_json)
                .map_err(|error| SdkError::Internal(format!("corrupt scope_json: {error}")))?,
            key,
            content,
            placement: region_from_db(&placement_str)?,
            priority: i32::try_from(priority_i64)
                .map_err(|_| SdkError::Internal(format!("corrupt priority: {priority_i64}")))?,
            content_digest: ContentDigest::from_hex(&digest_hex)?,
            blob_ref: BlobRef::new(blob_ref_str)?,
            created_at_unix_ms: i64_to_u64(created_i64, "created_at")?,
            updated_at_unix_ms: i64_to_u64(updated_i64, "updated_at")?,
        });
    }
    Ok(notes)
}

fn prune_orphaned_blobs_tx(tx: &rusqlite::Transaction<'_>) -> Result<(), SdkError> {
    tx.execute(
        "DELETE FROM note_blobs
         WHERE blob_ref NOT IN (SELECT DISTINCT blob_ref FROM memory_notes)",
        [],
    )
    .map_err(sqlite_err)?;
    Ok(())
}

const fn region_to_db(region: PromptRegion) -> &'static str {
    match region {
        PromptRegion::SystemInstructions => "system_instructions",
        PromptRegion::ToolDefs => "tool_defs",
        PromptRegion::SessionStartMemory => "session_start_memory",
        PromptRegion::HistoricalExchanges => "historical_exchanges",
        PromptRegion::TurnLocalRecall => "turn_local_recall",
        PromptRegion::VolatileTail => "volatile_tail",
        PromptRegion::CompactionEpoch => "compaction_epoch",
    }
}

fn region_from_db(raw: &str) -> Result<PromptRegion, SdkError> {
    match raw {
        "system_instructions" => Ok(PromptRegion::SystemInstructions),
        "tool_defs" => Ok(PromptRegion::ToolDefs),
        "session_start_memory" => Ok(PromptRegion::SessionStartMemory),
        "historical_exchanges" => Ok(PromptRegion::HistoricalExchanges),
        "turn_local_recall" => Ok(PromptRegion::TurnLocalRecall),
        "volatile_tail" => Ok(PromptRegion::VolatileTail),
        "compaction_epoch" => Ok(PromptRegion::CompactionEpoch),
        other => Err(SdkError::Internal(format!(
            "corrupt PromptRegion in memory_notes: `{other}`"
        ))),
    }
}

fn u64_to_i64(value: u64, field: &str) -> Result<i64, SdkError> {
    i64::try_from(value)
        .map_err(|_| SdkError::InvalidArgument(format!("`{field}` value {value} exceeds i64::MAX")))
}

fn i64_to_u64(value: i64, field: &str) -> Result<u64, SdkError> {
    u64::try_from(value)
        .map_err(|_| SdkError::Internal(format!("corrupt negative `{field}`: {value}")))
}

fn now_unix_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}
