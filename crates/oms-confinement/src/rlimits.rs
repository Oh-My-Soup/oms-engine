//! Resource limit computation (parent-side) and async-signal-safe `setrlimit` in `pre_exec`.

#![expect(
    unsafe_code,
    reason = "wraps the getrlimit(2) and setrlimit(2) libc calls"
)]

use std::io;

use crate::{error::ConfinementError, policy::ResourceLimits};

/// Precomputed kernel `rlimit` entries ready for zero-allocation `setrlimit` inside `pre_exec`.
///
/// `RLIMIT_NOFILE` is kept separate so it is applied *after* `landlock_restrict_self` closes
/// `ruleset_fd` and right before `seccomp` + `execve`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PreparedRlimits {
    /// `(resource, rlimit)` pairs applied before Landlock restriction.
    pre_entries: [Option<(libc::__rlimit_resource_t, libc::rlimit)>; 5],
    /// `RLIMIT_NOFILE` applied after closing the Landlock ruleset FD.
    nofile: Option<libc::rlimit>,
    /// Current parent `RLIMIT_NOFILE` soft cap (used only if `close_range` fallback is needed).
    parent_nofile_cur: i32,
}

impl PreparedRlimits {
    pub(crate) fn prepare(limits: &ResourceLimits) -> Result<Self, ConfinementError> {
        let requested_limits = [
            (
                libc::RLIMIT_CORE,
                "RLIMIT_CORE",
                limits.disable_core_dumps.then_some(0),
            ),
            (
                libc::RLIMIT_FSIZE,
                "RLIMIT_FSIZE",
                limits.max_file_size_bytes,
            ),
            (libc::RLIMIT_AS, "RLIMIT_AS", limits.max_address_space_bytes),
            (libc::RLIMIT_CPU, "RLIMIT_CPU", limits.max_cpu_seconds),
            (libc::RLIMIT_NPROC, "RLIMIT_NPROC", limits.max_processes),
        ];
        let mut pre_entries = [None; 5];
        for (entry, (resource, name, requested)) in pre_entries.iter_mut().zip(requested_limits) {
            if let Some(requested) = requested {
                *entry = Some((resource, clamped_limit(resource, name, requested)?));
            }
        }

        let current_nofile = query_limit(libc::RLIMIT_NOFILE, "RLIMIT_NOFILE")?;
        let parent_nofile_cur = (current_nofile.rlim_cur.min(65_536)) as i32;

        let nofile = limits
            .max_open_files
            .map(|requested| clamp_to_current(current_nofile, requested));

        Ok(Self {
            pre_entries,
            nofile,
            parent_nofile_cur,
        })
    }

    pub(crate) fn parent_nofile_fallback_cap(&self) -> i32 {
        self.parent_nofile_cur.max(1024)
    }

    /// Apply non-NOFILE resource limits inside `pre_exec`.
    ///
    /// # Safety
    /// Async-signal-safe: performs zero heap allocations.
    pub(crate) unsafe fn apply_pre_in_pre_exec(&self) -> Result<(), io::Error> {
        for (resource, rl) in self.pre_entries.iter().flatten() {
            // SAFETY: `rl` borrows an initialized `rlimit` that stays alive for the call, and
            // setrlimit only reads it.
            if unsafe { libc::setrlimit(*resource, rl) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    /// Apply `RLIMIT_NOFILE` inside `pre_exec` (called after `ruleset_fd` is closed).
    ///
    /// # Safety
    /// Async-signal-safe: performs zero heap allocations.
    pub(crate) unsafe fn apply_nofile_in_pre_exec(&self) -> Result<(), io::Error> {
        if let Some(rl) = &self.nofile {
            // SAFETY: `rl` borrows an initialized `rlimit` that stays alive for the call, and
            // setrlimit only reads it.
            if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, rl) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
}

fn query_limit(
    resource: libc::__rlimit_resource_t,
    name: &'static str,
) -> Result<libc::rlimit, ConfinementError> {
    let mut cur = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `cur` is a live, writable `rlimit` on this stack frame, which is all getrlimit
    // writes to.
    if unsafe { libc::getrlimit(resource, &raw mut cur) } != 0 {
        return Err(ConfinementError::RlimitQueryFailed {
            resource: name,
            source: io::Error::last_os_error(),
        });
    }
    Ok(cur)
}

fn clamp_to_current(current: libc::rlimit, requested: u64) -> libc::rlimit {
    let req = requested as libc::rlim_t;
    // Never attempt to raise rlim_max above the parent's existing hard limit (would fail with EPERM).
    let clamped = if current.rlim_max == libc::RLIM_INFINITY {
        req
    } else {
        req.min(current.rlim_max)
    };
    libc::rlimit {
        rlim_cur: clamped,
        rlim_max: clamped,
    }
}

fn clamped_limit(
    resource: libc::__rlimit_resource_t,
    name: &'static str,
    requested: u64,
) -> Result<libc::rlimit, ConfinementError> {
    let current = query_limit(resource, name)?;
    Ok(clamp_to_current(current, requested))
}
