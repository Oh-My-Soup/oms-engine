//! Resource limit computation (parent-side) and async-signal-safe `setrlimit` in `pre_exec`.

use std::io;

use crate::error::ConfinementError;
use crate::policy::ResourceLimits;

/// Precomputed kernel `rlimit` entries ready for zero-allocation `setrlimit` inside `pre_exec`.
///
/// `RLIMIT_NOFILE` is kept separate so it is applied *after* `landlock_restrict_self` closes
/// `ruleset_fd` and right before `seccomp` + `execve`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PreparedRlimits {
    /// `(resource, rlimit)` pairs applied before Landlock restriction.
    pre_entries: [(libc::__rlimit_resource_t, libc::rlimit); 5],
    pre_len: usize,
    /// `RLIMIT_NOFILE` applied after closing the Landlock ruleset FD.
    nofile: Option<libc::rlimit>,
    /// Current parent `RLIMIT_NOFILE` soft cap (used only if `close_range` fallback is needed).
    parent_nofile_cur: i32,
}

impl PreparedRlimits {
    pub(crate) fn prepare(limits: &ResourceLimits) -> Result<Self, ConfinementError> {
        let mut pre_entries = [(
            0 as libc::__rlimit_resource_t,
            libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            },
        ); 5];
        let mut pre_len = 0usize;

        if limits.disable_core_dumps {
            let rl = clamped_limit(libc::RLIMIT_CORE, "RLIMIT_CORE", 0)?;
            pre_entries[pre_len] = (libc::RLIMIT_CORE, rl);
            pre_len += 1;
        }

        if let Some(fsize) = limits.max_file_size_bytes {
            let rl = clamped_limit(libc::RLIMIT_FSIZE, "RLIMIT_FSIZE", fsize)?;
            pre_entries[pre_len] = (libc::RLIMIT_FSIZE, rl);
            pre_len += 1;
        }

        if let Some(as_bytes) = limits.max_address_space_bytes {
            let rl = clamped_limit(libc::RLIMIT_AS, "RLIMIT_AS", as_bytes)?;
            pre_entries[pre_len] = (libc::RLIMIT_AS, rl);
            pre_len += 1;
        }

        if let Some(cpu_secs) = limits.max_cpu_seconds {
            let rl = clamped_limit(libc::RLIMIT_CPU, "RLIMIT_CPU", cpu_secs)?;
            pre_entries[pre_len] = (libc::RLIMIT_CPU, rl);
            pre_len += 1;
        }

        if let Some(nproc) = limits.max_processes {
            let rl = clamped_limit(libc::RLIMIT_NPROC, "RLIMIT_NPROC", nproc)?;
            pre_entries[pre_len] = (libc::RLIMIT_NPROC, rl);
            pre_len += 1;
        }

        let current_nofile = query_limit(libc::RLIMIT_NOFILE, "RLIMIT_NOFILE")?;
        let parent_nofile_cur = (current_nofile.rlim_cur.min(65_536)) as i32;

        let nofile = match limits.max_open_files {
            Some(requested) => Some(clamp_to_current(current_nofile, requested)),
            None => None,
        };

        Ok(Self {
            pre_entries,
            pre_len,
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
        for &(resource, ref rl) in &self.pre_entries[..self.pre_len] {
            if libc::setrlimit(resource, rl) != 0 {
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
        if let Some(ref rl) = self.nofile {
            if libc::setrlimit(libc::RLIMIT_NOFILE, rl) != 0 {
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
    if unsafe { libc::getrlimit(resource, &mut cur) } != 0 {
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
