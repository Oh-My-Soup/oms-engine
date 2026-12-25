//! Opens the SQLite databases that hold decisions of this user, such as grants and update marks.

use std::{
    io::{self, ErrorKind},
    path::Path,
    sync::{Mutex, PoisonError},
    thread,
    time::{Duration, Instant},
};

use oms_platform_fs_safe::names::is_git_dir_name;
use oms_platform_user::{canonicalize, private};
use rusqlite::{Connection, ErrorCode};

use crate::{
    durable_files::{check_trusted, ensure_trusted_dir},
    error::StoreError,
};

/// How long to wait for a database that another connection has locked.
const BUSY_TIMEOUT: Duration = Duration::from_secs(30);
/// Pause between two attempts to switch a locked database to WAL mode.
const BUSY_PAUSE: Duration = Duration::from_millis(5);

/// Closing any descriptor of a file drops all POSIX locks that the process holds on it. Without
/// this lock, one thread could close the file that it created while another one already uses it
/// through SQLite.
static CREATE_LOCK: Mutex<()> = Mutex::new(());

/// Open the database at `db_path` in WAL mode, or create it so that only this user can read it.
///
/// `subject` names the database in errors. Rejects symlinks, paths inside `.git`, and files and
/// directories that belong to another user or that everyone can write.
pub(crate) fn open(db_path: &Path, subject: &str) -> Result<Connection, StoreError> {
    if db_path.as_os_str().is_empty() {
        return Err(StoreError::GrantStorePathUnsafe(format!(
            "the path of the {subject} must not be empty"
        )));
    }
    if db_path
        .components()
        .any(|component| component.as_os_str().to_str().is_some_and(is_git_dir_name))
    {
        return Err(StoreError::GrantStorePathUnsafe(format!(
            "refusing {subject} inside .git directory: '{}'",
            db_path.display()
        )));
    }

    let parent = db_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    ensure_trusted_dir(parent)?;
    // SQLite would create the file with the default permissions, and its write-ahead log gets the
    // permissions of the file.
    create_private(db_path)
        .map_err(|error| StoreError::io(format!("create '{}'", db_path.display()), error))?;
    if db_path.is_symlink() {
        return Err(StoreError::GrantStorePathUnsafe(format!(
            "refusing symlink {subject} database '{}'",
            db_path.display()
        )));
    }
    check_trusted(db_path)?;
    private::restrict_existing(db_path)
        .map_err(|error| StoreError::io(format!("chmod 0o600 '{}'", db_path.display()), error))?;

    let conn = Connection::open(db_path)?;
    enable_wal(&conn)?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
    conn.execute_batch(
        "
        PRAGMA synchronous = FULL;
        PRAGMA fullfsync = ON;
        PRAGMA checkpoint_fullfsync = ON;
        PRAGMA foreign_keys = ON;
        PRAGMA secure_delete = ON;
        ",
    )?;
    Ok(conn)
}

/// Switch the database to WAL mode and return the mode that it has now.
///
/// SQLite does not use its busy timeout for this switch. It fails at once while another connection
/// does the same or closes, so wait here.
fn enable_wal(conn: &Connection) -> rusqlite::Result<String> {
    let start = Instant::now();
    loop {
        match conn.query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0)) {
            Err(error) if is_locked(&error) && start.elapsed() < BUSY_TIMEOUT => {
                thread::sleep(BUSY_PAUSE);
            }
            switched => return switched,
        }
    }
}

fn is_locked(error: &rusqlite::Error) -> bool {
    matches!(
        error.sqlite_error_code(),
        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
    )
}

fn create_private(path: &Path) -> io::Result<()> {
    let _guard = CREATE_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    match private::create_new_file(path).map(drop) {
        Err(error) if error.kind() == ErrorKind::AlreadyExists => Ok(()),
        created => created,
    }
}

/// Fail if the database at `db_path` is inside `project_root` (RFC-0001 §5.2).
pub(crate) fn ensure_outside_project(
    db_path: &Path,
    project_root: &Path,
    subject: &str,
) -> Result<(), StoreError> {
    let real_db_path = canonicalize(db_path).unwrap_or_else(|_| db_path.to_path_buf());
    let real_root = canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf());
    if real_db_path.starts_with(&real_root) {
        return Err(StoreError::GrantStorePathUnsafe(format!(
            "{subject} '{}' must not reside inside project directory '{}'",
            real_db_path.display(),
            real_root.display()
        )));
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use std::{fs, os::unix::fs::PermissionsExt, sync::Barrier};

    use tempfile::TempDir;

    use super::*;
    use crate::{grants::HostGrantStore, tuf::TufStateStore};

    #[test]
    fn the_write_ahead_log_is_private_from_the_start() {
        let root = TempDir::new().unwrap();
        // Others may list this directory, so only the mode of the files protects them.
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o755)).unwrap();
        // The stores write their first tables while they open.
        let _grants = HostGrantStore::open(root.path().join("grants.sqlite")).unwrap();
        let _tuf_state = TufStateStore::open(root.path().join("tuf.sqlite")).unwrap();
        for name in [
            "grants.sqlite",
            "grants.sqlite-wal",
            "tuf.sqlite",
            "tuf.sqlite-wal",
        ] {
            let mode = fs::metadata(root.path().join(name))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{name}");
        }
    }

    #[test]
    fn a_symlink_is_refused() {
        let root = TempDir::new().unwrap();
        let link = root.path().join("grants.sqlite");
        std::os::unix::fs::symlink(root.path().join("other.sqlite"), &link).unwrap();
        assert!(matches!(
            open(&link, "grant store"),
            Err(StoreError::GrantStorePathUnsafe(_))
        ));
        assert!(!root.path().join("other.sqlite").exists());
    }

    /// SQLite does not wait for other connections when it switches a new database to WAL mode.
    #[test]
    fn a_new_database_can_be_opened_many_times_at_once() {
        let root = TempDir::new().unwrap();
        let start = Barrier::new(8);
        for round in 0..50 {
            let path = root.path().join(format!("{round}.sqlite"));
            thread::scope(|scope| {
                for _ in 0..8 {
                    scope.spawn(|| {
                        start.wait();
                        HostGrantStore::open(&path).unwrap();
                    });
                }
            });
        }
    }
}
