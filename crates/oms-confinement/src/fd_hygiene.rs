//! Async-signal-safe file descriptor hygiene for confined subprocesses.
//!
//! Ensures every inherited file descriptor `>= 3` (including parent descriptors created
//! without `O_CLOEXEC`) is closed atomically upon `execve()`, while preserving `std::process::Command`'s
//! internal `FD_CLOEXEC` error-reporting pipe so `pre_exec` / `execve` errors are still faithfully
//! propagated back to the parent process.

#![expect(
    unsafe_code,
    reason = "wraps the close_range(2) and fcntl(2) system calls"
)]

use std::io;

// Linux `close_range(2)` syscall number (identical on x86_64 and aarch64).
const SYS_CLOSE_RANGE: libc::c_long = 436;
const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;

/// Probe whether `close_range(..., CLOSE_RANGE_CLOEXEC)` is supported by the running kernel
/// without mutating any open file descriptors in the parent process.
pub(crate) fn probe_close_range_support() -> bool {
    // SAFETY: `close_range` takes only integers and accesses no caller memory. The range holds
    // only descriptor `u32::MAX`, which can never be open, so no descriptor changes.
    let ret = unsafe {
        libc::syscall(
            SYS_CLOSE_RANGE,
            u32::MAX as libc::c_uint,
            u32::MAX as libc::c_uint,
            CLOSE_RANGE_CLOEXEC,
        )
    };
    ret == 0
}

/// Mark every open file descriptor `>= 3` with `FD_CLOEXEC` inside `pre_exec`.
///
/// # Safety
/// Async-signal-safe: performs zero heap allocations and invokes only raw syscalls.
pub(crate) unsafe fn mark_fds_above_stdio_cloexec_in_pre_exec(
    fallback_max_fd: i32,
) -> Result<(), io::Error> {
    // SAFETY: `close_range` and `fcntl` with `F_GETFD`/`F_SETFD` take only integers and access no
    // caller memory. They set only `FD_CLOEXEC`, so every descriptor stays open and valid until
    // `execve`, and an unopened number is reported as `EBADF`.
    unsafe {
        let ret = libc::syscall(
            SYS_CLOSE_RANGE,
            3 as libc::c_uint,
            u32::MAX as libc::c_uint,
            CLOSE_RANGE_CLOEXEC,
        );
        if ret == 0 {
            return Ok(());
        }

        let err = io::Error::last_os_error();
        let raw = err.raw_os_error();
        if raw != Some(libc::ENOSYS) && raw != Some(libc::EINVAL) {
            return Err(err);
        }

        // Fallback for kernels older than Linux 5.11 (no CLOSE_RANGE_CLOEXEC):
        // iterate all descriptors 3..fallback_max_fd and set FD_CLOEXEC on any open descriptor.
        for fd in 3..fallback_max_fd {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags < 0 {
                let ferr = io::Error::last_os_error();
                if ferr.raw_os_error() == Some(libc::EBADF) {
                    continue;
                }
                return Err(ferr);
            }
            if (flags & libc::FD_CLOEXEC) == 0
                && libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) < 0
            {
                return Err(io::Error::last_os_error());
            }
        }

        Ok(())
    }
}
