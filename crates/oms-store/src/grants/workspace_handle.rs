//! The two names of the workspace root handle.
//!
//! Published modules ask for `workspace-root` in their signed manifests, while the programs
//! register the workspace as `workspace`. The manifests cannot change without signing them again,
//! so both names mean the same root when grants are compared and when a module is loaded.

use oms_contracts::{CapabilitySpec, ResourceHandleId};

const WORKSPACE_HANDLES: [&str; 2] = ["workspace", "workspace-root"];

/// Whether `handle` names the workspace root.
pub fn is_workspace_handle(handle: &ResourceHandleId) -> bool {
    WORKSPACE_HANDLES.contains(&handle.as_str())
}

pub(super) fn is_same_root(left: &ResourceHandleId, right: &ResourceHandleId) -> bool {
    left == right || (is_workspace_handle(left) && is_workspace_handle(right))
}

/// Copy `capabilities` with every name of the workspace root replaced by `host_handle`, the name
/// under which the host registered it. Other handles are left alone.
pub fn with_workspace_handle(
    capabilities: &[CapabilitySpec],
    host_handle: &ResourceHandleId,
) -> Vec<CapabilitySpec> {
    let mut renamed = capabilities.to_vec();
    rename(&mut renamed, host_handle);
    renamed
}

fn rename(capabilities: &mut [CapabilitySpec], host_handle: &ResourceHandleId) {
    for capability in capabilities {
        match capability {
            CapabilitySpec::FsRead { root_handle, .. }
            | CapabilitySpec::FsWrite { root_handle, .. } => {
                if is_workspace_handle(root_handle) {
                    root_handle.clone_from(host_handle);
                }
            }
            CapabilitySpec::Delegate { delegatable, .. } => rename(delegatable, host_handle),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use oms_contracts::FsConstraints;

    use super::*;

    fn read(root_handle: &str) -> CapabilitySpec {
        CapabilitySpec::FsRead {
            root_handle: ResourceHandleId::new(root_handle).unwrap(),
            subpath: None,
            constraints: FsConstraints::default(),
        }
    }

    #[test]
    fn only_the_workspace_is_renamed() {
        let host_handle = ResourceHandleId::new("workspace").unwrap();
        let delegate = |root_handle: &str| CapabilitySpec::Delegate {
            delegatable: vec![read(root_handle)],
            max_depth: 1,
        };
        assert_eq!(
            with_workspace_handle(
                &[
                    read("workspace-root"),
                    read("docs"),
                    delegate("workspace-root")
                ],
                &host_handle
            ),
            [read("workspace"), read("docs"), delegate("workspace")]
        );
    }
}
