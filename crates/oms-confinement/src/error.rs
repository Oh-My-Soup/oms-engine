use std::fmt;
use std::io;
use std::path::PathBuf;

/// Errors returned by `oms-confinement`.
///
/// Every failure is **fail-closed**: if the host kernel or runtime cannot
/// enforce the requested confinement guarantees, activation MUST be refused
/// rather than silently downgraded (RFC-0001 §4.3).
#[derive(Debug)]
pub enum ConfinementError {
    /// Host operating system is not supported for mandatory native confinement.
    UnsupportedPlatform { platform: &'static str },
    /// Host CPU architecture is not supported by the seccomp-BPF filter.
    UnsupportedArchitecture { arch: &'static str },
    /// The caller supplied an invalid or unsafe `ConfinementPolicy`.
    InvalidPolicy { reason: String },
    /// The executable path does not exist, cannot be canonicalized, or is not a regular file.
    InvalidExecPath { path: PathBuf, reason: String },
    /// The Linux kernel does not support Landlock (ABI < 1 or LSM disabled).
    LandlockUnavailable { source: io::Error },
    /// Creating or populating the Landlock ruleset failed.
    LandlockSetupFailed {
        context: &'static str,
        path: Option<PathBuf>,
        source: io::Error,
    },
    /// The Linux kernel does not support seccomp-BPF filter mode.
    SeccompUnavailable { source: io::Error },
    /// Constructing the seccomp-BPF filter program failed.
    SeccompProgramError { reason: String },
    /// Querying existing kernel resource limits failed.
    RlimitQueryFailed {
        resource: &'static str,
        source: io::Error,
    },
    /// Spawning the confined child process (or enforcing confinement in `pre_exec`) failed.
    SpawnFailed { source: io::Error },
}

impl fmt::Display for ConfinementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedPlatform { platform } => {
                write!(
                    f,
                    "fail-closed confinement is not implemented for platform '{platform}'"
                )
            }
            Self::UnsupportedArchitecture { arch } => {
                write!(
                    f,
                    "fail-closed seccomp-BPF confinement is not supported on architecture '{arch}'"
                )
            }
            Self::InvalidPolicy { reason } => {
                write!(f, "invalid confinement policy: {reason}")
            }
            Self::InvalidExecPath { path, reason } => {
                write!(
                    f,
                    "invalid confined executable path '{}': {reason}",
                    path.display()
                )
            }
            Self::LandlockUnavailable { source } => {
                write!(
                    f,
                    "Landlock LSM is unavailable on this kernel (refusing to downgrade): {source}"
                )
            }
            Self::LandlockSetupFailed {
                context,
                path: Some(path),
                source,
            } => {
                write!(
                    f,
                    "Landlock setup failed ({context}) for '{}': {source}",
                    path.display()
                )
            }
            Self::LandlockSetupFailed {
                context,
                path: None,
                source,
            } => {
                write!(f, "Landlock setup failed ({context}): {source}")
            }
            Self::SeccompUnavailable { source } => {
                write!(
                    f,
                    "seccomp-BPF filter mode is unavailable on this kernel (refusing to downgrade): {source}"
                )
            }
            Self::SeccompProgramError { reason } => {
                write!(f, "failed to assemble seccomp-BPF program: {reason}")
            }
            Self::RlimitQueryFailed { resource, source } => {
                write!(f, "failed to query kernel rlimit {resource}: {source}")
            }
            Self::SpawnFailed { source } => {
                write!(f, "failed to spawn confined child process: {source}")
            }
        }
    }
}

impl std::error::Error for ConfinementError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::LandlockUnavailable { source }
            | Self::LandlockSetupFailed { source, .. }
            | Self::SeccompUnavailable { source }
            | Self::RlimitQueryFailed { source, .. }
            | Self::SpawnFailed { source } => Some(source),
            Self::UnsupportedPlatform { .. }
            | Self::UnsupportedArchitecture { .. }
            | Self::InvalidPolicy { .. }
            | Self::InvalidExecPath { .. }
            | Self::SeccompProgramError { .. } => None,
        }
    }
}
