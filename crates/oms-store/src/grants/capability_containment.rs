//! Decides whether granted capabilities cover the requested ones.

use oms_contracts::{CapabilitySpec, RedirectPolicy, RelativeResourcePath};

use super::workspace_handle::is_same_root;

/// Conservative capability containment check (`requested ⊆ granted`, fail-closed).
pub fn capability_is_satisfied_by(requested: &CapabilitySpec, granted: &[CapabilitySpec]) -> bool {
    granted
        .iter()
        .any(|candidate| single_capability_covers(candidate, requested))
}

fn single_capability_covers(granted: &CapabilitySpec, requested: &CapabilitySpec) -> bool {
    if granted == requested {
        return true;
    }

    match (granted, requested) {
        (
            CapabilitySpec::FsRead {
                root_handle: g_root,
                subpath: g_sub,
                constraints: g_c,
            },
            CapabilitySpec::FsRead {
                root_handle: r_root,
                subpath: r_sub,
                constraints: r_c,
            },
        ) => {
            if !is_same_root(g_root, r_root) {
                return false;
            }
            if !subpath_covers(g_sub.as_ref(), r_sub.as_ref(), g_c.allow_subdirectories) {
                return false;
            }
            if let Some(g_max) = g_c.max_read_bytes {
                match r_c.max_read_bytes {
                    Some(r_max) if r_max <= g_max => {}
                    _ => return false,
                }
            }
            if r_c.allow_list_dir && !g_c.allow_list_dir {
                return false;
            }
            if r_c.allow_subdirectories && !g_c.allow_subdirectories {
                return false;
            }
            if !g_c.allowed_extensions.is_empty() {
                if r_c.allowed_extensions.is_empty() {
                    return false;
                }
                for ext in &r_c.allowed_extensions {
                    if !g_c.allowed_extensions.contains(ext) {
                        return false;
                    }
                }
            }
            true
        }
        (
            CapabilitySpec::FsWrite {
                root_handle: g_root,
                subpath: g_sub,
                max_write_bytes: g_max,
            },
            CapabilitySpec::FsWrite {
                root_handle: r_root,
                subpath: r_sub,
                max_write_bytes: r_max,
            },
        ) => {
            if !is_same_root(g_root, r_root) {
                return false;
            }
            if !subpath_covers(g_sub.as_ref(), r_sub.as_ref(), true) {
                return false;
            }
            if let Some(limit) = g_max {
                match r_max {
                    Some(req_lim) if req_lim <= limit => {}
                    _ => return false,
                }
            }
            true
        }
        (
            CapabilitySpec::ProcessSpawn {
                allowed_program_handles: g_progs,
                allow_network: g_net,
            },
            CapabilitySpec::ProcessSpawn {
                allowed_program_handles: r_progs,
                allow_network: r_net,
            },
        ) => (!r_net || *g_net) && r_progs.iter().all(|handle| g_progs.contains(handle)),
        (
            CapabilitySpec::NetworkConnect {
                origin: g_origin,
                protocol: g_proto,
                redirect_policy: g_redir,
            },
            CapabilitySpec::NetworkConnect {
                origin: r_origin,
                protocol: r_proto,
                redirect_policy: r_redir,
            },
        ) => {
            origins_equal(g_origin, r_origin)
                && g_proto == r_proto
                && redirect_policy_covers(g_redir, r_redir)
        }
        (
            CapabilitySpec::SessionRead {
                session_scope: g_scope,
            },
            CapabilitySpec::SessionRead {
                session_scope: r_scope,
            },
        )
        | (
            CapabilitySpec::SessionAppend {
                session_scope: g_scope,
            },
            CapabilitySpec::SessionAppend {
                session_scope: r_scope,
            },
        ) => g_scope.is_none() || g_scope == r_scope,
        (
            CapabilitySpec::ArtifactRead {
                artifact_scope: g_scope,
            },
            CapabilitySpec::ArtifactRead {
                artifact_scope: r_scope,
            },
        ) => g_scope.is_none() || g_scope == r_scope,
        (
            CapabilitySpec::Delegate {
                delegatable: g_del,
                max_depth: g_depth,
            },
            CapabilitySpec::Delegate {
                delegatable: r_del,
                max_depth: r_depth,
            },
        ) => {
            r_depth <= g_depth
                && r_del
                    .iter()
                    .all(|req_sub| capability_is_satisfied_by(req_sub, g_del))
        }
        _ => false,
    }
}

fn subpath_covers(
    granted: Option<&RelativeResourcePath>,
    requested: Option<&RelativeResourcePath>,
    allow_subdirectories: bool,
) -> bool {
    match (granted, requested) {
        (None, None) => true,
        (None, Some(requested_path)) => allow_subdirectories || requested_path.is_root(),
        (Some(granted_path), None) => granted_path.is_root(),
        (Some(granted_path), Some(requested_path)) => {
            if granted_path.is_root() {
                return allow_subdirectories || requested_path.is_root();
            }
            if granted_path == requested_path {
                return true;
            }
            if !allow_subdirectories {
                return false;
            }
            requested_path
                .as_str()
                .strip_prefix(granted_path.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
        }
    }
}

fn canonicalize_network_origin(raw: &str) -> Option<String> {
    let parsed = url::Url::parse(raw.trim()).ok()?;
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || !matches!(parsed.path(), "" | "/")
    {
        return None;
    }
    let host = parsed.host_str().filter(|name| !name.is_empty())?;
    let port = parsed.port_or_known_default()?;
    Some(format!(
        "{}://{}:{}",
        parsed.scheme().to_ascii_lowercase(),
        host.to_ascii_lowercase(),
        port
    ))
}

fn origins_equal(left: &str, right: &str) -> bool {
    match (
        canonicalize_network_origin(left),
        canonicalize_network_origin(right),
    ) {
        (Some(canonical_left), Some(canonical_right)) => canonical_left == canonical_right,
        _ => left == right,
    }
}

fn redirect_policy_covers(granted: &RedirectPolicy, requested: &RedirectPolicy) -> bool {
    if granted == requested {
        return true;
    }
    match (granted, requested) {
        (_, RedirectPolicy::DenyAll) => true,
        (
            RedirectPolicy::AllowListedOrigins { origins: g_origins },
            RedirectPolicy::AllowListedOrigins { origins: r_origins },
        ) => r_origins
            .iter()
            .all(|ro| g_origins.iter().any(|go| origins_equal(go, ro))),
        _ => false,
    }
}
