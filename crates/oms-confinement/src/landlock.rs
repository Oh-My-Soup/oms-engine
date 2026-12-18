//! Linux Landlock LSM (ABI v1–v6) probing, ruleset construction, and `pre_exec` enforcement.

use std::collections::HashSet;
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::error::ConfinementError;
use crate::policy::ConfinementPolicy;

// Linux Landlock syscall numbers (identical across x86_64, aarch64, riscv64, etc.).
const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

// Filesystem access rights (ABI v1: bits 0..=12)
const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
// ABI v2
const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
// ABI v3
const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;
// ABI v5
const LANDLOCK_ACCESS_FS_IOCTL_DEV: u64 = 1 << 15;

// Network access rights (ABI v4)
const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

// Scope flags (ABI v6)
const LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
const LANDLOCK_SCOPE_SIGNAL: u64 = 1 << 1;

/// Access rights valid on regular file `parent_fd` targets.
/// Passing directory-only flags for a regular file makes `landlock_add_rule` return `EINVAL`.
const FS_FILE_ALLOWED_MASK: u64 = LANDLOCK_ACCESS_FS_EXECUTE
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_TRUNCATE
    | LANDLOCK_ACCESS_FS_IOCTL_DEV;

const FS_HANDLED_V1: u64 = LANDLOCK_ACCESS_FS_EXECUTE
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_READ_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_CHAR
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SOCK
    | LANDLOCK_ACCESS_FS_MAKE_FIFO
    | LANDLOCK_ACCESS_FS_MAKE_BLOCK
    | LANDLOCK_ACCESS_FS_MAKE_SYM;

const FS_READ_ONLY_DIR: u64 = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
const FS_READ_ONLY_FILE: u64 = LANDLOCK_ACCESS_FS_READ_FILE;
const FS_EXEC_FILE: u64 = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_EXECUTE;
const FS_EXEC_DIR: u64 =
    LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_EXECUTE;

/// Read-write directory grant: intentionally excludes `EXECUTE`, device node creation
/// (`MAKE_CHAR`, `MAKE_BLOCK`), sockets/FIFOs (`MAKE_SOCK`, `MAKE_FIFO`), and `IOCTL_DEV`.
const FS_READ_WRITE_DIR: u64 = LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_READ_DIR
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SYM
    | LANDLOCK_ACCESS_FS_REFER
    | LANDLOCK_ACCESS_FS_TRUNCATE;

const FS_READ_WRITE_FILE: u64 =
    LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE;

const SYSTEM_LIB_DIRS: &[&str] = &["/lib", "/lib64", "/usr/lib", "/usr/lib64"];
const SYSTEM_LD_CONFIG_PATHS: &[&str] = &[
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
];

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

/// Probe the highest Landlock ABI version supported by the running kernel.
///
/// Fails closed if Landlock is disabled or unsupported (`ENOSYS` / `EOPNOTSUPP` / ABI < 1).
pub(crate) fn probe_abi_version() -> Result<u32, ConfinementError> {
    let ret = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if ret < 1 {
        let source = if ret < 0 {
            io::Error::last_os_error()
        } else {
            io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unexpected Landlock ABI version: {ret}"),
            )
        };
        return Err(ConfinementError::LandlockUnavailable { source });
    }
    Ok(ret as u32)
}

fn ruleset_attr_for_abi(abi: u32, allow_network: bool) -> (LandlockRulesetAttr, usize) {
    let mut handled_fs = FS_HANDLED_V1;
    if abi >= 2 {
        handled_fs |= LANDLOCK_ACCESS_FS_REFER;
    }
    if abi >= 3 {
        handled_fs |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    if abi >= 5 {
        handled_fs |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
    }

    let handled_net = if abi >= 4 && !allow_network {
        LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP
    } else {
        0
    };

    let scoped = if abi >= 6 {
        LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL
    } else {
        0
    };

    let size = if abi >= 6 {
        24
    } else if abi >= 4 {
        16
    } else {
        8
    };

    (
        LandlockRulesetAttr {
            handled_access_fs: handled_fs,
            handled_access_net: handled_net,
            scoped,
        },
        size,
    )
}

/// Pre-built Landlock ruleset descriptor created in the parent process prior to `fork()`.
///
/// Keeping ruleset creation in the parent ensures zero heap allocations and zero
/// path-resolution work inside `pre_exec`.
pub(crate) struct PreparedLandlock {
    ruleset_fd: OwnedFd,
    abi_version: u32,
    canonical_exec_path: PathBuf,
    allow_proc_self_status: bool,
}

impl PreparedLandlock {
    pub(crate) fn prepare(policy: &ConfinementPolicy) -> Result<Self, ConfinementError> {
        let abi_version = probe_abi_version()?;

        let canonical_exec_path =
            std::fs::canonicalize(&policy.exec_path).map_err(|e| {
                ConfinementError::InvalidExecPath {
                    path: policy.exec_path.clone(),
                    reason: format!("cannot canonicalize executable: {e}"),
                }
            })?;
        let exec_meta = std::fs::metadata(&canonical_exec_path).map_err(|e| {
            ConfinementError::InvalidExecPath {
                path: canonical_exec_path.clone(),
                reason: format!("cannot stat executable: {e}"),
            }
        })?;
        if !exec_meta.is_file() {
            return Err(ConfinementError::InvalidExecPath {
                path: canonical_exec_path,
                reason: "executable path is not a regular file".to_owned(),
            });
        }

        let (attr, attr_size) = ruleset_attr_for_abi(abi_version, policy.allow_network);
        let handled_fs = attr.handled_access_fs;

        let raw_fd = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                &attr as *const LandlockRulesetAttr,
                attr_size,
                0u32,
            )
        };
        if raw_fd < 0 {
            return Err(ConfinementError::LandlockSetupFailed {
                context: "landlock_create_ruleset",
                path: None,
                source: io::Error::last_os_error(),
            });
        }
        let ruleset_fd = unsafe { OwnedFd::from_raw_fd(raw_fd as RawFd) };

        // Belt-and-suspenders: ensure FD_CLOEXEC is set on the ruleset descriptor.
        let flags = unsafe { libc::fcntl(ruleset_fd.as_raw_fd(), libc::F_GETFD) };
        if flags < 0 {
            return Err(ConfinementError::LandlockSetupFailed {
                context: "fcntl(F_GETFD) on ruleset_fd",
                path: None,
                source: io::Error::last_os_error(),
            });
        }
        if unsafe {
            libc::fcntl(
                ruleset_fd.as_raw_fd(),
                libc::F_SETFD,
                flags | libc::FD_CLOEXEC,
            )
        } < 0
        {
            return Err(ConfinementError::LandlockSetupFailed {
                context: "fcntl(F_SETFD, FD_CLOEXEC) on ruleset_fd",
                path: None,
                source: io::Error::last_os_error(),
            });
        }

        // Track `(dev, ino, access_mask)` to avoid duplicate kernel rules (e.g. `/lib` -> `/usr/lib`).
        let mut seen: HashSet<(u64, u64, u64)> = HashSet::new();

        // 1. Target executable binary (read + execute).
        add_path_rule(
            ruleset_fd.as_raw_fd(),
            &canonical_exec_path,
            FS_EXEC_FILE & handled_fs,
            FS_EXEC_FILE & handled_fs,
            handled_fs,
            false,
            &mut seen,
        )?;

        // 2. Standard system shared libraries / dynamic linker cache (if enabled).
        if policy.include_system_libs {
            for dir in SYSTEM_LIB_DIRS {
                add_path_rule(
                    ruleset_fd.as_raw_fd(),
                    Path::new(dir),
                    FS_EXEC_DIR & handled_fs,
                    FS_EXEC_FILE & handled_fs,
                    handled_fs,
                    true,
                    &mut seen,
                )?;
            }
            for cfg_path in SYSTEM_LD_CONFIG_PATHS {
                add_path_rule(
                    ruleset_fd.as_raw_fd(),
                    Path::new(cfg_path),
                    FS_READ_ONLY_DIR & handled_fs,
                    FS_READ_ONLY_FILE & handled_fs,
                    handled_fs,
                    true,
                    &mut seen,
                )?;
            }
        }

        // 3. Explicitly authorized read-only paths (fail closed if missing).
        for ro_path in &policy.read_only_paths {
            add_path_rule(
                ruleset_fd.as_raw_fd(),
                ro_path,
                FS_READ_ONLY_DIR & handled_fs,
                FS_READ_ONLY_FILE & handled_fs,
                handled_fs,
                false,
                &mut seen,
            )?;
        }

        // 4. Explicitly authorized read-write paths (fail closed if missing).
        for rw_path in &policy.read_write_paths {
            add_path_rule(
                ruleset_fd.as_raw_fd(),
                rw_path,
                FS_READ_WRITE_DIR & handled_fs,
                FS_READ_WRITE_FILE & handled_fs,
                handled_fs,
                false,
                &mut seen,
            )?;
        }

        Ok(Self {
            ruleset_fd,
            abi_version,
            canonical_exec_path,
            allow_proc_self_status: policy.allow_proc_self_status,
        })
    }

    pub(crate) fn raw_fd(&self) -> RawFd {
        self.ruleset_fd.as_raw_fd()
    }

    pub(crate) fn abi_version(&self) -> u32 {
        self.abi_version
    }

    pub(crate) fn canonical_exec_path(&self) -> &Path {
        &self.canonical_exec_path
    }

    pub(crate) fn allow_proc_self_status(&self) -> bool {
        self.allow_proc_self_status
    }
}

fn add_path_rule(
    ruleset_fd: RawFd,
    path: &Path,
    dir_access: u64,
    file_access: u64,
    handled_fs: u64,
    ignore_missing: bool,
    seen: &mut HashSet<(u64, u64, u64)>,
) -> Result<(), ConfinementError> {
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        ConfinementError::InvalidPolicy {
            reason: format!("path '{}' contains an interior NUL byte", path.display()),
        }
    })?;

    let raw_path_fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if raw_path_fd < 0 {
        let err = io::Error::last_os_error();
        if ignore_missing && err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(());
        }
        return Err(ConfinementError::LandlockSetupFailed {
            context: "open(O_PATH)",
            path: Some(path.to_path_buf()),
            source: err,
        });
    }
    let path_fd = unsafe { OwnedFd::from_raw_fd(raw_path_fd) };

    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(path_fd.as_raw_fd(), &mut st) } != 0 {
        return Err(ConfinementError::LandlockSetupFailed {
            context: "fstat(O_PATH)",
            path: Some(path.to_path_buf()),
            source: io::Error::last_os_error(),
        });
    }

    let file_type = st.st_mode & libc::S_IFMT;
    let allowed_access = if file_type == libc::S_IFDIR {
        dir_access & handled_fs
    } else if file_type == libc::S_IFREG {
        file_access & FS_FILE_ALLOWED_MASK & handled_fs
    } else {
        return Err(ConfinementError::InvalidPolicy {
            reason: format!(
                "Landlock path '{}' must be a regular file or directory",
                path.display()
            ),
        });
    };

    if allowed_access == 0 {
        return Err(ConfinementError::InvalidPolicy {
            reason: format!(
                "computed empty Landlock access mask for '{}'",
                path.display()
            ),
        });
    }

    let key = (st.st_dev, st.st_ino, allowed_access);
    if !seen.insert(key) {
        return Ok(());
    }

    let attr = LandlockPathBeneathAttr {
        allowed_access,
        parent_fd: path_fd.as_raw_fd(),
    };
    let ret = unsafe {
        libc::syscall(
            SYS_LANDLOCK_ADD_RULE,
            ruleset_fd,
            LANDLOCK_RULE_PATH_BENEATH,
            &attr as *const LandlockPathBeneathAttr,
            0u32,
        )
    };
    if ret != 0 {
        return Err(ConfinementError::LandlockSetupFailed {
            context: "landlock_add_rule",
            path: Some(path.to_path_buf()),
            source: io::Error::last_os_error(),
        });
    }

    Ok(())
}

/// Enforce the prepared Landlock ruleset inside the child's `pre_exec` hook.
///
/// # Safety
/// - Async-signal-safe: performs zero heap allocations and only invokes raw Linux syscalls.
/// - Caller MUST have already set `PR_SET_NO_NEW_PRIVS = 1`.
/// - Closes `ruleset_fd` inside the child after enforcing `landlock_restrict_self`.
pub(crate) unsafe fn enforce_in_pre_exec(
    ruleset_fd: RawFd,
    allow_proc_self_status: bool,
) -> Result<(), io::Error> {
    if allow_proc_self_status {
        let status_fd = libc::open(
            b"/proc/self/status\0".as_ptr().cast::<libc::c_char>(),
            libc::O_PATH | libc::O_CLOEXEC,
        );
        if status_fd >= 0 {
            let attr = LandlockPathBeneathAttr {
                allowed_access: LANDLOCK_ACCESS_FS_READ_FILE,
                parent_fd: status_fd,
            };
            let add_ret = libc::syscall(
                SYS_LANDLOCK_ADD_RULE,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &attr as *const LandlockPathBeneathAttr,
                0u32,
            );
            let add_err = if add_ret != 0 {
                Some(io::Error::last_os_error())
            } else {
                None
            };
            let _ = libc::close(status_fd);
            if let Some(err) = add_err {
                return Err(err);
            }
        } else {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ENOENT) {
                return Err(err);
            }
        }
    }

    let ret = libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32);
    let restrict_err = if ret != 0 {
        Some(io::Error::last_os_error())
    } else {
        None
    };

    // Close the ruleset descriptor in the child regardless of outcome.
    let _ = libc::close(ruleset_fd);

    if let Some(err) = restrict_err {
        return Err(err);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attr_sizes_match_landlock_abi_versions() {
        let (a1, s1) = ruleset_attr_for_abi(1, false);
        assert_eq!(s1, 8);
        assert_eq!(a1.handled_access_fs, FS_HANDLED_V1);
        assert_eq!(a1.handled_access_net, 0);
        assert_eq!(a1.scoped, 0);

        let (a2, s2) = ruleset_attr_for_abi(2, false);
        assert_eq!(s2, 8);
        assert_ne!(a2.handled_access_fs & LANDLOCK_ACCESS_FS_REFER, 0);

        let (a3, s3) = ruleset_attr_for_abi(3, false);
        assert_eq!(s3, 8);
        assert_ne!(a3.handled_access_fs & LANDLOCK_ACCESS_FS_TRUNCATE, 0);

        let (a4, s4) = ruleset_attr_for_abi(4, false);
        assert_eq!(s4, 16);
        assert_eq!(
            a4.handled_access_net,
            LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP
        );

        let (a4_net, _) = ruleset_attr_for_abi(4, true);
        assert_eq!(a4_net.handled_access_net, 0);

        let (a5, s5) = ruleset_attr_for_abi(5, false);
        assert_eq!(s5, 16);
        assert_ne!(a5.handled_access_fs & LANDLOCK_ACCESS_FS_IOCTL_DEV, 0);

        let (a6, s6) = ruleset_attr_for_abi(6, false);
        assert_eq!(s6, 24);
        assert_eq!(
            a6.scoped,
            LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL
        );
    }

    #[test]
    fn path_beneath_attr_is_packed_12_bytes() {
        assert_eq!(std::mem::size_of::<LandlockPathBeneathAttr>(), 12);
    }
}
