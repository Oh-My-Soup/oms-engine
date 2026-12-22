//! Compares what the tools of a module ask for with what the module was granted.

use oms_contracts::{CapabilitySpec, ToolDescriptor};

use super::capability_containment::capability_is_satisfied_by;
use crate::error::StoreError;

/// Limit `requested` to one of the `granted` capabilities.
///
/// Returns `requested` if a grant covers it. A request that states no byte limit gets the limit of
/// the grant. Returns `None` if no grant covers the request, for example because it states a higher
/// limit.
pub fn limit_to_grant(
    requested: &CapabilitySpec,
    granted: &[CapabilitySpec],
) -> Option<CapabilitySpec> {
    if capability_is_satisfied_by(requested, granted) {
        return Some(requested.clone());
    }
    granted.iter().find_map(|candidate| {
        let limited = with_limit_of(requested, candidate)?;
        capability_is_satisfied_by(&limited, std::slice::from_ref(candidate)).then_some(limited)
    })
}

/// Copy `requested` with the byte limit of `granted`, if it is the same kind and states none.
fn with_limit_of(requested: &CapabilitySpec, granted: &CapabilitySpec) -> Option<CapabilitySpec> {
    let mut limited = requested.clone();
    let (limit, granted_limit) = match (&mut limited, granted) {
        (
            CapabilitySpec::FsRead { constraints, .. },
            CapabilitySpec::FsRead {
                constraints: granted_constraints,
                ..
            },
        ) => (
            &mut constraints.max_read_bytes,
            granted_constraints.max_read_bytes,
        ),
        (
            CapabilitySpec::FsWrite {
                max_write_bytes, ..
            },
            CapabilitySpec::FsWrite {
                max_write_bytes: granted_limit,
                ..
            },
        ) => (max_write_bytes, *granted_limit),
        _ => return None,
    };
    if limit.is_some() {
        return None;
    }
    *limit = granted_limit;
    Some(limited)
}

/// Fail if a tool asks for a capability that `allowed` does not cover.
pub fn tools_exceeding_capabilities(
    tools: &[ToolDescriptor],
    allowed: &[CapabilitySpec],
) -> Result<(), StoreError> {
    for tool in tools {
        for requested in &tool.required_capabilities {
            if limit_to_grant(requested, allowed).is_none() {
                return Err(StoreError::ToolExceedsGrant {
                    tool_id: tool.tool_id.clone(),
                    capability: serde_json::to_string(requested)?,
                });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use oms_contracts::{
        ApprovalSeverity, FsConstraints, MountMode, ResourceHandleId, SchedulingClass,
        SpeculationClass,
    };

    use super::*;

    fn read(root_handle: &str, max_read_bytes: Option<u64>) -> CapabilitySpec {
        CapabilitySpec::FsRead {
            root_handle: ResourceHandleId::new(root_handle).unwrap(),
            subpath: None,
            constraints: FsConstraints {
                max_read_bytes,
                allow_list_dir: true,
                allow_subdirectories: true,
                allowed_extensions: Vec::new(),
            },
        }
    }

    fn write(max_write_bytes: Option<u64>) -> CapabilitySpec {
        CapabilitySpec::FsWrite {
            root_handle: ResourceHandleId::new("workspace").unwrap(),
            subpath: None,
            max_write_bytes,
        }
    }

    fn tool(required_capabilities: Vec<CapabilitySpec>) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: "tool".to_owned(),
            description: String::new(),
            input_schema_json: serde_json::json!({ "type": "object" }),
            scheduling_class: SchedulingClass::Read,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Low,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities,
        }
    }

    #[test]
    fn an_unstated_limit_becomes_the_limit_of_the_grant() {
        let granted = [read("workspace", Some(100)), write(Some(50))];
        assert_eq!(
            limit_to_grant(&read("workspace", None), &granted),
            Some(read("workspace", Some(100)))
        );
        assert_eq!(
            limit_to_grant(&write(None), &granted),
            Some(write(Some(50)))
        );
        assert_eq!(
            limit_to_grant(&read("workspace", Some(10)), &granted),
            Some(read("workspace", Some(10)))
        );
        assert_eq!(
            limit_to_grant(&read("workspace", Some(101)), &granted),
            None
        );
        assert_eq!(limit_to_grant(&read("docs", None), &granted), None);
        assert_eq!(limit_to_grant(&write(None), &[]), None);
    }

    #[test]
    fn a_tool_may_not_ask_for_more_than_the_grant() {
        // Signed manifests name the workspace `workspace-root`.
        let granted = [read("workspace-root", Some(100))];
        tools_exceeding_capabilities(&[tool(vec![read("workspace", None)])], &granted).unwrap();

        let error =
            tools_exceeding_capabilities(&[tool(vec![write(Some(1))])], &granted).unwrap_err();
        assert!(
            matches!(&error, StoreError::ToolExceedsGrant { tool_id, .. } if tool_id == "tool"),
            "{error}"
        );
    }
}
