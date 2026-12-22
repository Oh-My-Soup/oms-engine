//! Fail-closed OS confinement for OMS `ConfinedNative` subprocesses (RFC-0001 §4.3).
//!
//! Enforces a coordinated Linux confinement boundary before `execve`:
//! - **Landlock LSM (ABI v1–v6)**: default-deny filesystem visibility (explicitly allowing only
//!   the canonical executable, optional system dynamic-linker paths, and caller-authorized
//!   `read_only_paths` / `read_write_paths`), plus ABI v4+ TCP bind/connect denial when
//!   `!allow_network` and ABI v6 IPC/signal domain scoping.
//! - **`PR_SET_NO_NEW_PRIVS`**: enabled and verified via `PR_GET_NO_NEW_PRIVS`.
//! - **seccomp-BPF**: architecture + x32 ABI validation, unconditional denial of dangerous
//!   kernel/escape syscalls (`ptrace`, `mount`, `unshare`, `setns`, `bpf`, `io_uring_*`,
//!   `userfaultfd`, `keyctl`, module/kexec syscalls, namespace `clone` flags, `prlimit64` on
//!   another process, etc.), default-deny network syscalls (`!allow_network`), and default-deny
//!   subprocess spawning (`!allow_subprocess`, while permitting OS threads via
//!   `clone(CLONE_THREAD)`).
//! - **Resource limits (`setrlimit`)**: `RLIMIT_CORE = 0`, `RLIMIT_FSIZE`, `RLIMIT_AS`,
//!   `RLIMIT_NOFILE`, and optional `RLIMIT_CPU` / `RLIMIT_NPROC`.
//! - **Descriptor & environment hygiene**: `env_clear()` + explicit allowlist, working directory
//!   reset to `/` by default, and `close_range(3, u32::MAX, CLOSE_RANGE_CLOEXEC)` (with fallback)
//!   so no parent FD > 2 leaks across `execve`.
//! - **Process-tree lifecycle**: `setpgid(0, 0)` + `PR_SET_PDEATHSIG(SIGKILL)` + whole-group
//!   `SIGKILL` cleanup via [`ConfinedChild::kill_tree`] and [`Drop`].
//!
//! **Fail-closed guarantee**: if any required OS confinement primitive is unsupported or fails,
//! spawning fails with [`ConfinementError`] and never silently downgrades.

mod error;
mod policy;

#[cfg(target_os = "linux")]
mod fd_hygiene;
#[cfg(target_os = "linux")]
mod landlock;
#[cfg(target_os = "linux")]
mod rlimits;
#[cfg(target_os = "linux")]
mod seccomp;

use std::{ffi::OsStr, io, process::ExitStatus};

use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout};

pub use crate::{
    error::ConfinementError,
    policy::{
        AppliedConfinement, ConfinementCapabilities, ConfinementPolicy,
        DEFAULT_MAX_ADDRESS_SPACE_BYTES, DEFAULT_MAX_OPEN_FILES, DEFAULT_WRITE_MAX_FILE_SIZE_BYTES,
        MIN_OPEN_FILES, ResourceLimits, StdioConfig, StdioMode,
    },
};

/// Probe whether the running host kernel supports all mandatory fail-closed confinement primitives.
///
/// Returns `Ok(ConfinementCapabilities)` only when both Landlock (ABI >= 1) and
/// seccomp-BPF (`SECCOMP_RET_ERRNO` and `SECCOMP_RET_KILL_PROCESS`) are available.
pub fn probe_confinement_support() -> Result<ConfinementCapabilities, ConfinementError> {
    #[cfg(not(target_os = "linux"))]
    {
        Err(ConfinementError::UnsupportedPlatform {
            platform: std::env::consts::OS,
        })
    }

    #[cfg(target_os = "linux")]
    {
        let landlock_abi_version = landlock::probe_abi_version()?;
        seccomp::probe_seccomp_support()?;
        let close_range_supported = fd_hygiene::probe_close_range_support();
        Ok(ConfinementCapabilities {
            landlock_abi_version,
            seccomp_filter_supported: true,
            close_range_supported,
        })
    }
}

/// Spawn a confined child process with piped `stdin`, `stdout`, and `stderr`.
///
/// Convenience wrapper around [`spawn_confined_with_stdio`] using [`StdioConfig::Piped`],
/// suitable for driving `oms-wire` Protobuf RPC over stdio from `oms-runtime` and `oms-store`.
///
/// # Note on `PR_SET_PDEATHSIG`
/// On Linux, `PR_SET_PDEATHSIG(SIGKILL)` fires when the spawning *OS thread* exits.
/// Call `spawn_confined` from a long-lived thread (e.g. a Tokio worker thread or main thread)
/// rather than a short-lived thread that terminates while the child is expected to keep running.
pub fn spawn_confined<I, S>(
    policy: &ConfinementPolicy,
    args: I,
) -> Result<ConfinedChild, ConfinementError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    spawn_confined_with_stdio(policy, args, StdioConfig::Piped)
}

/// Spawn a confined child process with explicit [`StdioConfig`].
///
/// Fail-closed: validates `policy`, verifies Landlock and seccomp kernel support,
/// constructs all Landlock rules / seccomp BPF instructions / clamped rlimits prior
/// to `fork()`, and enforces all restrictions atomically inside `pre_exec` before `execve()`.
pub fn spawn_confined_with_stdio<I, S>(
    policy: &ConfinementPolicy,
    args: I,
    stdio: StdioConfig,
) -> Result<ConfinedChild, ConfinementError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (policy, args, stdio);
        return Err(ConfinementError::UnsupportedPlatform {
            platform: std::env::consts::OS,
        });
    }

    #[cfg(target_os = "linux")]
    {
        policy.validate()?;

        // 1. Verify kernel confinement primitives before spawning (fail closed).
        seccomp::probe_seccomp_support()?;
        let prepared_landlock = landlock::PreparedLandlock::prepare(policy)?;
        let prepared_seccomp =
            seccomp::PreparedSeccomp::build(policy.allow_network, policy.allow_subprocess)?;
        let prepared_rlimits = rlimits::PreparedRlimits::prepare(&policy.rlimits)?;

        let ruleset_fd = prepared_landlock.raw_fd();
        let landlock_abi_version = prepared_landlock.abi_version();
        let allow_proc_self_status = prepared_landlock.allow_proc_self_status();
        let canonical_exec_path = prepared_landlock.canonical_exec_path().to_path_buf();
        let fallback_max_fd = prepared_rlimits.parent_nofile_fallback_cap();
        #[expect(unsafe_code, reason = "calls getpid(2) through libc")]
        // SAFETY: `getpid` takes no arguments, accesses no caller memory and cannot fail.
        let parent_pid = unsafe { libc::getpid() };

        // 2. Build tokio::process::Command with clean env, controlled CWD, and requested stdio.
        let (stdin_cfg, stdout_cfg, stderr_cfg) = stdio.into_triplet();
        let mut cmd = tokio::process::Command::new(&canonical_exec_path);
        cmd.args(args);
        cmd.stdin(stdin_cfg);
        cmd.stdout(stdout_cfg);
        cmd.stderr(stderr_cfg);

        // Clear all inherited environment variables and apply explicit allowlist only.
        cmd.env_clear();
        for (key, value) in &policy.allowed_env {
            cmd.env(key, value);
        }

        // Prevent leaking host CWD unless explicitly configured.
        match &policy.working_dir {
            Some(dir) => {
                cmd.current_dir(dir);
            }
            None => {
                cmd.current_dir("/");
            }
        }

        // 3. Install async-signal-safe, zero-allocation confinement sequence in `pre_exec`.
        #[expect(
            unsafe_code,
            reason = "installs the pre_exec hook that applies setpgid, prctl, setrlimit, Landlock and seccomp"
        )]
        // SAFETY: Every operation inside this closure uses precomputed values and raw Linux
        // syscalls with zero heap allocations and zero mutex acquisitions.
        unsafe {
            cmd.pre_exec(move || {
                // Create a dedicated process group so the host can reliably kill the entire tree.
                if libc::setpgid(0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }

                // Ensure the child dies with SIGKILL if the parent thread/process dies.
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                // Close the fork-to-prctl race window: if parent already died, abort before exec.
                if libc::getppid() != parent_pid {
                    return Err(io::Error::from_raw_os_error(libc::EPIPE));
                }

                // Mark all inherited FDs >= 3 as FD_CLOEXEC so nothing above stdio survives execve,
                // while keeping Rust's internal CLOEXEC error pipe intact until execve.
                fd_hygiene::mark_fds_above_stdio_cloexec_in_pre_exec(fallback_max_fd)?;

                // Apply non-NOFILE resource limits (CORE, FSIZE, AS, CPU, NPROC).
                prepared_rlimits.apply_pre_in_pre_exec()?;

                // Enforce and verify PR_SET_NO_NEW_PRIVS (required for unprivileged Landlock + seccomp).
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1 {
                    return Err(io::Error::from_raw_os_error(libc::EPERM));
                }

                // Enforce Landlock filesystem (+ ABI v4+ net, ABI v6 scope) ruleset and close ruleset_fd.
                landlock::enforce_in_pre_exec(ruleset_fd, allow_proc_self_status)?;

                // Now that ruleset_fd is closed, enforce RLIMIT_NOFILE.
                prepared_rlimits.apply_nofile_in_pre_exec()?;

                // Install seccomp-BPF filter last, immediately before execve().
                seccomp::install_in_pre_exec(prepared_seccomp.as_slice())?;

                Ok(())
            });
        }

        // 4. Spawn child while `prepared_landlock` keeps the parent's `ruleset_fd` alive
        //    across `fork()` + `pre_exec` + `execve()`.
        let spawn_result = cmd.spawn();
        drop(prepared_landlock);

        let child = spawn_result.map_err(|source| ConfinementError::SpawnFailed { source })?;
        let pid = child.id().ok_or_else(|| ConfinementError::SpawnFailed {
            source: io::Error::other("spawned confined child did not report a PID"),
        })?;
        let process_group = i32::try_from(pid).map_err(|_| ConfinementError::SpawnFailed {
            source: io::Error::other(format!("spawned child PID {pid} exceeds i32::MAX")),
        })?;

        let applied = AppliedConfinement {
            authorization_domain_id: policy.authorization_domain_id.clone(),
            exec_path: canonical_exec_path,
            pid,
            pgid: process_group,
            landlock_abi_version,
            seccomp_installed: true,
            no_new_privs: true,
            pdeathsig_installed: true,
            allow_network: policy.allow_network,
            allow_subprocess: policy.allow_subprocess,
        };

        Ok(ConfinedChild {
            child,
            pgid: process_group,
            applied,
            exit_status: None,
            pgid_killed: false,
        })
    }
}

/// Send `SIGKILL` to every process in the group led by `leader_pid`.
///
/// This is for unconfined children started with `Command::process_group(0)`, which makes the child
/// the leader of its own group. [`ConfinedChild`] does the same for confined children.
///
/// Pass the pid that spawn returned, and call this only while that child has not been reaped. Until
/// then the kernel cannot give the number to another process or group. For a Tokio child, use the
/// value of `Child::id()` at the time of the call, because it is `None` once the child was reaped.
///
/// A descendant that moved to another group or session is not killed. It is not an error if the
/// group does not exist.
///
/// # Errors
///
/// Returns [`io::ErrorKind::InvalidInput`] for 0 and 1, which `kill(2)` would treat as the caller's
/// own group and as every process, and for a value that is not a valid pid. Returns
/// [`io::ErrorKind::Unsupported`] on systems other than Unix.
pub fn kill_process_group(leader_pid: u32) -> io::Result<()> {
    let group = i32::try_from(leader_pid)
        .ok()
        .filter(|group| *group > 1)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{leader_pid} is not a process group that can be killed"),
            )
        })?;

    #[cfg(not(unix))]
    {
        let _ = group;
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    #[cfg(unix)]
    {
        #[expect(unsafe_code, reason = "calls kill(2) through libc")]
        // SAFETY: `kill` takes two integers and accesses no caller memory. `group` is at least 2,
        // so negating it cannot overflow and never yields 0 or -1.
        let ret = unsafe { libc::kill(-group, libc::SIGKILL) };
        if ret != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error);
            }
        }
        Ok(())
    }
}

/// A running OS-confined child process with dedicated process-group cleanup and
/// authorization-domain tagging.
///
/// Dropping a `ConfinedChild` immediately sends `SIGKILL` to its entire process group
/// (`-pgid`) unless the process group has already been signaled, ensuring neither
/// the leader nor any orphaned grandchildren can outlive supervision.
#[derive(Debug)]
pub struct ConfinedChild {
    child: Child,
    pgid: i32,
    applied: AppliedConfinement,
    exit_status: Option<ExitStatus>,
    pgid_killed: bool,
}

impl ConfinedChild {
    /// OS process ID of the confined child (`None` after the process has been reaped).
    pub fn id(&self) -> Option<u32> {
        self.child.id()
    }

    /// Process group ID (`pgid`) created via `setpgid(0, 0)` for whole-tree cleanup.
    pub fn pgid(&self) -> i32 {
        self.pgid
    }

    /// Authorization domain identifier bound to this confined process (RFC-0001 §4.3, B5).
    pub fn authorization_domain_id(&self) -> &str {
        &self.applied.authorization_domain_id
    }

    /// Returns `true` iff this process belongs to `domain_id` (guard against cross-domain reuse).
    pub fn matches_domain(&self, domain_id: &str) -> bool {
        self.applied.authorization_domain_id == domain_id
    }

    /// Verified confinement metadata applied to this child process.
    pub fn applied_confinement(&self) -> &AppliedConfinement {
        &self.applied
    }

    /// Borrow the child's piped `stdin`, if present.
    pub fn stdin(&mut self) -> Option<&mut ChildStdin> {
        self.child.stdin.as_mut()
    }

    /// Borrow the child's piped `stdout`, if present.
    pub fn stdout(&mut self) -> Option<&mut ChildStdout> {
        self.child.stdout.as_mut()
    }

    /// Borrow the child's piped `stderr`, if present.
    pub fn stderr(&mut self) -> Option<&mut ChildStderr> {
        self.child.stderr.as_mut()
    }

    /// Take ownership of the child's piped `stdin` (e.g. to hand to an `oms-wire` writer task).
    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.child.stdin.take()
    }

    /// Take ownership of the child's piped `stdout` (e.g. to hand to an `oms-wire` reader task).
    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child.stdout.take()
    }

    /// Take ownership of the child's piped `stderr`.
    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.child.stderr.take()
    }

    /// Immutable reference to the underlying `tokio::process::Child`.
    pub fn inner(&self) -> &Child {
        &self.child
    }

    /// Mutable reference to the underlying `tokio::process::Child`.
    pub fn inner_mut(&mut self) -> &mut Child {
        &mut self.child
    }

    /// Non-blocking poll for child termination.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        if let Some(status) = self.exit_status {
            return Ok(Some(status));
        }
        let status = self.child.try_wait()?;
        if let Some(exit_status) = status {
            self.exit_status = Some(exit_status);
        }
        Ok(status)
    }

    /// Wait asynchronously for the confined child to exit and reap it.
    pub async fn wait(&mut self) -> io::Result<ExitStatus> {
        if let Some(status) = self.exit_status {
            return Ok(status);
        }
        let status = self.child.wait().await?;
        self.exit_status = Some(status);
        Ok(status)
    }

    /// Immediately send `SIGKILL` to the child's entire process group (`-pgid`) without awaiting reap.
    ///
    /// Tracks `pgid_killed` separately from `exit_status` so orphaned grandchildren are still
    /// killed even if the leader process was already reaped via `wait()` / `try_wait()`, while
    /// avoiding repeated signaling of a previously killed PGID.
    pub fn start_kill_tree(&mut self) -> io::Result<()> {
        if !self.pgid_killed {
            #[cfg(target_os = "linux")]
            if self.pgid > 0 {
                #[expect(unsafe_code, reason = "calls kill(2) through libc")]
                // SAFETY: `kill` takes two integers and accesses no caller memory. `self.pgid` is
                // positive here, so negating it cannot overflow and never yields 0, which would
                // target the caller's own process group.
                let ret = unsafe { libc::kill(-self.pgid, libc::SIGKILL) };
                if ret != 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() != Some(libc::ESRCH) {
                        return Err(err);
                    }
                }
            }
            self.pgid_killed = true;
        }
        if self.exit_status.is_some() || self.child.id().is_none() {
            return Ok(());
        }
        // Fallback/belt-and-suspenders on the leader PID itself.
        match self.child.start_kill() {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::InvalidInput => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Send `SIGKILL` to the entire confined process group (`-pgid`) and cleanly reap the child.
    ///
    /// Always signals `-pgid` once (even if `wait()`/`try_wait()` already reaped the leader child),
    /// and remains idempotent across subsequent calls.
    pub async fn kill_tree(&mut self) -> io::Result<ExitStatus> {
        self.start_kill_tree()?;
        if let Some(status) = self.exit_status {
            return Ok(status);
        }
        let status = self.child.wait().await?;
        self.exit_status = Some(status);
        Ok(status)
    }
}

impl Drop for ConfinedChild {
    fn drop(&mut self) {
        if !self.pgid_killed || (self.exit_status.is_none() && self.child.id().is_some()) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "drop cannot return an error, so the kill is best effort here"
            )]
            let _ = self.start_kill_tree();
        }
    }
}
