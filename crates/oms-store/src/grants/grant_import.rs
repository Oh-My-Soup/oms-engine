//! Copies the grants of a program's old grant store into the shared one, once.

use std::{fs, io::ErrorKind, path::Path};

use oms_contracts::CapabilityEpoch;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use super::grant_store::{
    META_CAPABILITY_EPOCH_KEY, META_POLICY_EPOCH_KEY, read_meta_u64, u64_to_sql_i64, write_meta_u64,
};
use crate::{durable_files::check_trusted, error::StoreError};

/// Import the grant store at `source_path`, unless this was done before. The old file is only read.
///
/// `source_name` identifies the old store in the shared one. It must stay the same, or grants that
/// were revoked in the meantime would come back.
pub(super) fn import_grants_once(
    conn: &mut Connection,
    source_name: &str,
    source_path: &Path,
) -> Result<(), StoreError> {
    let marker = format!("imported_from:{source_name}");
    if is_marked(conn, &marker)? {
        return Ok(());
    }
    let meta = match fs::symlink_metadata(source_path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(StoreError::io(
                format!("lstat old grant store '{}'", source_path.display()),
                error,
            ));
        }
    };
    if !meta.is_file() {
        return Err(StoreError::GrantStorePathUnsafe(format!(
            "old grant store '{}' is not a regular file",
            source_path.display()
        )));
    }
    // SQLite also reads the write-ahead log next to the file, so nobody else may have put one there.
    if let Some(dir) = source_path.parent() {
        check_trusted(dir)?;
    }
    check_trusted(source_path)?;
    let source = source_path.to_str().ok_or_else(|| {
        StoreError::GrantStorePathUnsafe(format!(
            "path of the old grant store '{}' is not valid UTF-8",
            source_path.display()
        ))
    })?;

    conn.execute("ATTACH DATABASE ?1 AS source", params![source])?;
    let imported = import_attached(conn, &marker);
    let detached = conn.execute_batch("DETACH DATABASE source");
    imported?;
    detached?;
    Ok(())
}

fn import_attached(conn: &mut Connection, marker: &str) -> Result<(), StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // Another process may have imported the store since the first check.
    if is_marked(&tx, marker)? {
        return Ok(());
    }
    let table_count: i64 = tx.query_row(
        "SELECT COUNT(*) FROM source.sqlite_master
          WHERE type = 'table' AND name IN ('store_meta', 'host_grants')",
        [],
        |row| row.get(0),
    )?;
    if table_count != 2 {
        return Ok(());
    }

    // A grant is valid only at the current policy epoch. Bring both stores to the same epoch, so
    // that valid grants stay valid and outdated ones stay outdated.
    let own_policy = read_meta_u64(&tx, META_POLICY_EPOCH_KEY)?;
    let source_policy = read_source_meta(&tx, META_POLICY_EPOCH_KEY)?;
    let policy = own_policy.max(source_policy);
    tx.execute(
        "UPDATE main.host_grants SET policy_epoch = ?1 WHERE policy_epoch = ?2",
        params![u64_to_sql_i64(policy)?, u64_to_sql_i64(own_policy)?],
    )?;
    write_meta_u64(&tx, META_POLICY_EPOCH_KEY, policy)?;

    // When both stores have the same grant, the newer decision counts. An outdated grant does not
    // replace a valid one, but a newer revocation always counts. The times are whole seconds, so a
    // revocation also wins against a grant of the same second.
    tx.execute(
        "
        INSERT INTO main.host_grants (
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
        )
        SELECT grant_id,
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
               CASE WHEN policy_epoch = ?1 THEN ?2 ELSE policy_epoch END,
               capability_epoch,
               approved_at,
               expires_at_unix_ms,
               revoked_at
          FROM source.host_grants
         WHERE policy_epoch <= ?1
        ON CONFLICT DO UPDATE SET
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
            revoked_at = excluded.revoked_at
        WHERE (excluded.revoked_at IS NOT NULL
               AND MAX(excluded.approved_at, excluded.revoked_at)
                   >= MAX(host_grants.approved_at, COALESCE(host_grants.revoked_at, 0)))
           OR (excluded.policy_epoch >= host_grants.policy_epoch
               AND excluded.approved_at
                   > MAX(host_grants.approved_at, COALESCE(host_grants.revoked_at, 0)))
        ",
        params![u64_to_sql_i64(source_policy)?, u64_to_sql_i64(policy)?],
    )?;

    let own_capability = read_meta_u64(&tx, META_CAPABILITY_EPOCH_KEY)?;
    let source_capability = read_source_meta(&tx, META_CAPABILITY_EPOCH_KEY)?;
    let capability = CapabilityEpoch::new(own_capability.max(source_capability)).checked_next()?;
    write_meta_u64(&tx, META_CAPABILITY_EPOCH_KEY, capability.as_u64())?;

    write_meta_u64(&tx, marker, 1)?;
    tx.commit()?;
    Ok(())
}

fn is_marked(conn: &Connection, marker: &str) -> Result<bool, StoreError> {
    let found = conn
        .query_row(
            "SELECT 1 FROM main.store_meta WHERE key = ?1",
            params![marker],
            |_| Ok(()),
        )
        .optional()?;
    Ok(found.is_some())
}

fn read_source_meta(conn: &Connection, key: &str) -> Result<u64, StoreError> {
    let value: String = conn.query_row(
        "SELECT value FROM source.store_meta WHERE key = ?1",
        params![key],
        |row| row.get(0),
    )?;
    value.parse().map_err(|error| {
        StoreError::InvalidStoreIndex(format!("corrupt '{key}' in the old grant store: {error}"))
    })
}

#[cfg(test)]
mod tests {
    use oms_contracts::{
        ArtifactDigest, ExecutionContextScope, ModuleId, ModuleIdentity, ModuleTransport,
        PublisherId, StoreTrustRootId, TargetTriple,
    };
    use tempfile::TempDir;

    use super::super::HostGrantStore;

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

    fn grant(store: &HostGrantStore, module_id: &str) {
        store
            .grant(
                &identity(module_id),
                &ExecutionContextScope::UserGlobal,
                Vec::new(),
                store.current_policy_epoch().unwrap(),
                None,
            )
            .unwrap();
    }

    fn is_granted(store: &HostGrantStore, module_id: &str) -> bool {
        store
            .is_authorized(
                &identity(module_id),
                &ExecutionContextScope::UserGlobal,
                &[],
                store.current_policy_epoch().unwrap(),
            )
            .unwrap()
            .is_authorized()
    }

    #[test]
    fn grants_of_both_programs_are_found_in_the_shared_store() {
        let home = TempDir::new().unwrap();
        let old_path = |name: &str| home.path().join(name).join("grants.sqlite");

        let old_oms = HostGrantStore::open(old_path("oms-v2")).unwrap();
        grant(&old_oms, "both");
        grant(&old_oms, "only-oms");
        let old_next = HostGrantStore::open(old_path("oms-next")).unwrap();
        grant(&old_next, "both");
        grant(&old_next, "outdated");
        old_next.advance_policy_epoch().unwrap();
        grant(&old_next, "only-next");

        let shared = HostGrantStore::open_shared(home.path()).unwrap();
        assert_eq!(shared.db_path(), old_path("oms"));
        for module_id in ["both", "only-oms", "only-next"] {
            assert!(is_granted(&shared, module_id), "{module_id}");
        }
        assert!(!is_granted(&shared, "outdated"));
        assert_eq!(old_oms.list_all_grants().unwrap().len(), 2);

        // A second start must not bring a revoked grant back.
        let revoked = shared
            .revoke_module("only-oms", &ExecutionContextScope::UserGlobal)
            .unwrap();
        assert_eq!(revoked.len(), 1);
        let reopened = HostGrantStore::open_shared(home.path()).unwrap();
        assert!(!is_granted(&reopened, "only-oms"));
        assert!(is_granted(&reopened, "both"));
    }

    #[test]
    fn a_revocation_in_the_second_of_another_grant_counts() {
        let home = TempDir::new().unwrap();
        for (name, decision) in [
            ("oms-v2", "approved_at = 100"),
            ("oms-next", "approved_at = 100, revoked_at = 100"),
        ] {
            let old = HostGrantStore::open(home.path().join(name).join("grants.sqlite")).unwrap();
            grant(&old, "both");
            old.lock_conn()
                .execute_batch(&format!("UPDATE host_grants SET {decision}"))
                .unwrap();
        }
        let shared = HostGrantStore::open_shared(home.path()).unwrap();
        assert!(!is_granted(&shared, "both"));
    }

    #[cfg(unix)]
    #[test]
    fn an_old_store_in_a_directory_that_everyone_can_write_is_refused() {
        use std::{fs, os::unix::fs::PermissionsExt};

        let home = TempDir::new().unwrap();
        let old_dir = home.path().join("oms-v2");
        grant(
            &HostGrantStore::open(old_dir.join("grants.sqlite")).unwrap(),
            "module",
        );
        let set_mode = |mode| {
            fs::set_permissions(&old_dir, fs::Permissions::from_mode(mode)).unwrap();
        };

        set_mode(0o777);
        let error = HostGrantStore::open_shared(home.path()).unwrap_err();
        assert!(error.to_string().contains("oms-v2"), "{error}");

        set_mode(0o700);
        let shared = HostGrantStore::open_shared(home.path()).unwrap();
        assert!(is_granted(&shared, "module"));
    }
}
