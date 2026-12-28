//! Approval policy, the built-in approval channels and the resources that a call is approved for.

mod restricted_paths;

use std::{collections::BTreeSet, path::PathBuf};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalDecision, ApprovalRequest, ApprovalSeverity, CapabilitySpec, RelativeResourcePath,
    ResourceHandleId, TrustClass,
};
use oms_kernel::{
    ApprovalChannel, ApprovalMode, AuthorityLayers, CapabilitySet, DenyReason, PolicyDecision,
    PolicyEvalInput, admit_capability, evaluate_policy,
};
use oms_sdk::{SdkError, TrustedApprovalChannel};
use serde_json::Value;

use self::restricted_paths::RestrictedPaths;
use super::session::{SessionCoordinator, now_unix_ms};
use crate::{
    kernel_bridge::{authority_layers_for_request, capability_set_from_spec},
    tool_host::{ModuleGrant, RegisteredTool, ToolBackend},
};

/// Trusted approval channel that approves every request bound strictly to its exact
/// [`AuthorizationBinding`](oms_contracts::AuthorizationBinding). Useful for automated workflows
/// and tests.
#[derive(Debug, Default, Clone, Copy)]
pub struct AutoApproveTrustedChannel;

#[async_trait]
impl TrustedApprovalChannel for AutoApproveTrustedChannel {
    async fn request_approval(&self, req: ApprovalRequest) -> Result<ApprovalDecision, SdkError> {
        Ok(ApprovalDecision::ApprovedOnce {
            binding: req.binding,
            decided_at_unix_ms: now_unix_ms(),
        })
    }
}

/// Trusted approval channel that denies every interactive approval prompt (fail-closed default).
#[derive(Debug, Clone)]
pub struct DenyAllApprovalChannel {
    pub reason: String,
    pub hard_denial: bool,
}

impl Default for DenyAllApprovalChannel {
    fn default() -> Self {
        Self {
            reason: "interactive approval denied by default fail-closed channel".to_owned(),
            hard_denial: false,
        }
    }
}

#[async_trait]
impl TrustedApprovalChannel for DenyAllApprovalChannel {
    async fn request_approval(&self, _req: ApprovalRequest) -> Result<ApprovalDecision, SdkError> {
        Ok(ApprovalDecision::Denied {
            reason: self.reason.clone(),
            hard_denial: self.hard_denial,
            decided_at_unix_ms: now_unix_ms(),
        })
    }
}

/// Policy and interactive approval settings evaluated via `oms_kernel::evaluate_policy`.
#[derive(Debug, Clone)]
pub struct ApprovalPolicyConfig {
    /// Operator approval UX mode (`Default`, `PromptAll`, `Yolo`).
    pub mode: ApprovalMode,
    /// Origin channel tag passed to `oms_kernel::ApprovalBinding::mint` (must be `TrustedApprovalUi`).
    pub channel_kind: ApprovalChannel,
    /// Folders that ALWAYS force an uncacheable prompt (even under `Yolo`), relative to the
    /// workspace root or absolute. The paths that a tool reports in its capabilities are checked,
    /// and every string argument that is a path. Any call that can touch files outside a single
    /// reported path (such as a sandboxed module with filesystem access, or a built-in tool with
    /// root-scoped, directory-listing, subdirectory, or write filesystem capabilities) counts as
    /// restricted if it names no path or names a folder with a restricted one below it, whenever
    /// this list is not empty. Names are compared without case. Symlinks are not followed, and the
    /// text of a shell command is not searched for paths.
    pub restricted_paths: Vec<String>,
    /// Absolute path of the workspace root. Needed to compare absolute paths with relative ones:
    /// without it, a relative entry of `restricted_paths` restricts every absolute path.
    pub workspace_root: Option<PathBuf>,
    /// Tools subject to hard `ToolDeny` (precedes everything).
    pub denied_tools: BTreeSet<String>,
    /// Tools subject to hard `UserDeny` (precedes capability check and `RestrictedFolder`).
    pub user_denied_tools: BTreeSet<String>,
    /// Lowest [`ApprovalSeverity`] at which a tool prompts under `Default` mode although its
    /// capabilities alone do not require it. It counts only where the host sets the severity,
    /// which is for built-in tools and WebAssembly components. The severity that a confined
    /// native module reports never decides whether the user is asked.
    pub prompt_severity_threshold: ApprovalSeverity,
    /// When post-approval middleware mutates arguments (`KernelError::ApprovalInvalidated`):
    /// - `false` (default, fail-closed): deny the call immediately without dispatch.
    /// - `true`: re-request fresh approval over `TrustedApprovalChannel` bound to the mutated op.
    pub reauthorize_on_invalidation: bool,
}

impl Default for ApprovalPolicyConfig {
    fn default() -> Self {
        Self {
            mode: ApprovalMode::Default,
            channel_kind: ApprovalChannel::TrustedApprovalUi,
            restricted_paths: Vec::new(),
            workspace_root: None,
            denied_tools: BTreeSet::new(),
            user_denied_tools: BTreeSet::new(),
            prompt_severity_threshold: ApprovalSeverity::Medium,
            reauthorize_on_invalidation: false,
        }
    }
}

impl SessionCoordinator {
    /// Decide a call through `oms_kernel::evaluate_policy`, once for each capability it needs.
    ///
    /// The configured authority layers are narrowed for each capability: the `module` layer to
    /// the part of the host grant that covers it, and the `invocation` layer to what this call
    /// resolved to.
    pub(super) fn evaluate_call_policy(
        &self,
        tool_name: &str,
        registered: &RegisteredTool,
        call: &ResolvedCall,
        arguments: &Value,
    ) -> PolicyDecision {
        let tool_deny = self.approval_policy.denied_tools.contains(tool_name);
        let user_deny = self.approval_policy.user_denied_tools.contains(tool_name);
        let restricted_folder = RestrictedPaths {
            folders: &self.approval_policy.restricted_paths,
            workspace_root: self.approval_policy.workspace_root.as_deref(),
        }
        .restrict(
            &call.handles,
            &call.subpaths,
            arguments,
            uses_unreported_files(registered, call),
        );
        let requires_prompt = self.requires_prompt(registered, call);

        let mut requests: Vec<(CapabilitySet, AuthorityLayers)> = call
            .capabilities
            .iter()
            .map(|capability| {
                let requested = capability_set_from_spec(capability);
                let covered = registered
                    .grant
                    .as_ref()
                    .is_none_or(|grant| grant.limit(capability).is_some());
                let layers =
                    authority_layers_for_request(&self.authority_layers, &requested, covered);
                (requested, layers)
            })
            .collect();
        if requests.is_empty() {
            requests.push((CapabilitySet::empty(), self.authority_layers));
        }

        let mut combined = PolicyDecision::Allow;
        for (requested, layers) in requests {
            let decision = evaluate_policy(&PolicyEvalInput {
                layers,
                requested,
                tool_deny,
                user_deny,
                restricted_folder,
                requires_prompt,
                approval_mode: self.approval_policy.mode,
            });
            if let PolicyDecision::Deny { reason } = decision {
                return PolicyDecision::Deny { reason };
            }
            // Explicit defense-in-depth verification via `admit_capability`.
            if admit_capability(&layers, &requested).is_err() {
                return PolicyDecision::Deny {
                    reason: DenyReason::CapabilityDenied,
                };
            }
            if let PolicyDecision::Prompt { cacheable, .. } = decision {
                let all_cacheable = match combined {
                    PolicyDecision::Prompt {
                        cacheable: previous,
                        ..
                    } => previous && cacheable,
                    PolicyDecision::Allow | PolicyDecision::Deny { .. } => cacheable,
                };
                combined = PolicyDecision::Prompt {
                    cacheable: all_cacheable,
                    extension_answerable: false,
                };
            }
        }

        if call.unmatched_argument_root {
            return PolicyDecision::Deny {
                reason: DenyReason::CapabilityDenied,
            };
        }

        combined
    }

    /// Whether the user must be asked, from what the call can do and who vouches for the tool.
    fn requires_prompt(&self, registered: &RegisteredTool, call: &ResolvedCall) -> bool {
        if effect_severity(registered, call) > ApprovalSeverity::Low {
            return true;
        }
        match registered.trust_class {
            TrustClass::ConfinedNative => false,
            TrustClass::TrustedStatic
            | TrustClass::ConfinedComponent
            | TrustClass::PrivilegedService => {
                registered.descriptor.approval_severity
                    >= self.approval_policy.prompt_severity_threshold
            }
        }
    }
}

/// Whether the call can use files whose individual paths are not reported to the policy check.
///
/// Confined modules cannot report per-call paths, so any filesystem access (or filesystem-capable
/// sandbox) counts. Built-in (`TrustedStatic`) tools can report per-call capabilities, so a call
/// that only reads a single concrete `subpath` without directory listing or subdirectory access
/// reports its exact file; any broader filesystem capability (root-scoped `subpath: None` or root,
/// directory listing, subdirectory traversal, `FsWrite`, or delegating one) can reach unreported
/// files and must name safe paths just like confined modules.
fn uses_unreported_files(registered: &RegisteredTool, call: &ResolvedCall) -> bool {
    match &registered.backend {
        ToolBackend::TrustedStatic(_) => call
            .capabilities
            .iter()
            .any(static_capability_uses_unreported_files),
        ToolBackend::ConfinedRpc(handle) => {
            handle.sandbox_has_fs_access()
                || handle.sandbox_severity() > ApprovalSeverity::Low
                || call.capabilities.iter().any(capability_uses_files)
        }
        ToolBackend::ConfinedWasm(_) => call.capabilities.iter().any(capability_uses_files),
    }
}

fn capability_uses_files(capability: &CapabilitySpec) -> bool {
    match capability {
        CapabilitySpec::FsRead { .. } | CapabilitySpec::FsWrite { .. } => true,
        CapabilitySpec::Delegate { delegatable, .. } => {
            delegatable.iter().any(capability_uses_files)
        }
        CapabilitySpec::ProcessSpawn { .. }
        | CapabilitySpec::NetworkConnect { .. }
        | CapabilitySpec::SecretUse { .. }
        | CapabilitySpec::SessionRead { .. }
        | CapabilitySpec::SessionAppend { .. }
        | CapabilitySpec::ArtifactRead { .. } => false,
    }
}

fn static_capability_uses_unreported_files(capability: &CapabilitySpec) -> bool {
    match capability {
        CapabilitySpec::FsRead {
            subpath,
            constraints,
            ..
        } => {
            subpath.as_ref().is_none_or(RelativeResourcePath::is_root)
                || constraints.allow_list_dir
                || constraints.allow_subdirectories
        }
        CapabilitySpec::FsWrite { .. } => true,
        CapabilitySpec::Delegate { delegatable, .. } => delegatable
            .iter()
            .any(static_capability_uses_unreported_files),
        CapabilitySpec::ProcessSpawn { .. }
        | CapabilitySpec::NetworkConnect { .. }
        | CapabilitySpec::SecretUse { .. }
        | CapabilitySpec::SessionRead { .. }
        | CapabilitySpec::SessionAppend { .. }
        | CapabilitySpec::ArtifactRead { .. } => false,
    }
}

/// Severity that an approval prompt shows. What the tool reports can raise it, but not lower it.
pub(super) fn prompt_severity(
    registered: &RegisteredTool,
    call: &ResolvedCall,
) -> ApprovalSeverity {
    effect_severity(registered, call).max(registered.descriptor.approval_severity)
}

/// Severity of the worst thing that the call can do. Anything above `Low` changes something, runs
/// a program, uses a secret or leaves the machine, so the user is asked.
fn effect_severity(registered: &RegisteredTool, call: &ResolvedCall) -> ApprovalSeverity {
    let sandbox = match &registered.backend {
        ToolBackend::ConfinedRpc(handle) => handle.sandbox_severity(),
        ToolBackend::TrustedStatic(_) | ToolBackend::ConfinedWasm(_) => ApprovalSeverity::Low,
    };
    sandbox.max(highest_severity(&call.capabilities))
}

fn highest_severity(capabilities: &[CapabilitySpec]) -> ApprovalSeverity {
    capabilities
        .iter()
        .map(capability_severity)
        .max()
        .unwrap_or(ApprovalSeverity::Low)
}

fn capability_severity(capability: &CapabilitySpec) -> ApprovalSeverity {
    match capability {
        CapabilitySpec::FsRead { .. }
        | CapabilitySpec::SessionRead { .. }
        | CapabilitySpec::ArtifactRead { .. } => ApprovalSeverity::Low,
        CapabilitySpec::FsWrite { .. }
        | CapabilitySpec::NetworkConnect { .. }
        | CapabilitySpec::SessionAppend { .. } => ApprovalSeverity::Medium,
        CapabilitySpec::ProcessSpawn { .. } | CapabilitySpec::SecretUse { .. } => {
            ApprovalSeverity::High
        }
        CapabilitySpec::Delegate { delegatable, .. } => highest_severity(delegatable),
    }
}

/// What one call touches and needs, resolved from its arguments without any I/O.
#[derive(Debug, Clone)]
pub(super) struct ResolvedCall {
    pub(super) handles: Vec<ResourceHandleId>,
    /// The path that the approval is bound to.
    pub(super) path: Option<String>,
    /// The paths that the needed capabilities name, relative to the workspace root.
    subpaths: Vec<RelativeResourcePath>,
    /// The needed capabilities, limited by the host grant as far as it covers them.
    pub(super) capabilities: Vec<CapabilitySpec>,
    /// Whether `arguments["root_handle"]` named a root not authorized by any required filesystem
    /// capability.
    unmatched_argument_root: bool,
}

impl ResolvedCall {
    pub(super) fn new(
        required: Vec<CapabilitySpec>,
        grant: Option<&ModuleGrant>,
        arguments: &Value,
    ) -> Self {
        let raw_argument_root = arguments.get("root_handle").and_then(Value::as_str);
        let argument_root = raw_argument_root.and_then(|raw| ResourceHandleId::new(raw).ok());
        let path = arguments
            .get("path")
            .or_else(|| arguments.get("rel_path"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);

        let mut subpaths = Vec::new();
        let mut handles = Vec::new();
        let mut capabilities = Vec::with_capacity(required.len());
        for capability in required {
            if let CapabilitySpec::FsRead {
                root_handle,
                subpath,
                ..
            }
            | CapabilitySpec::FsWrite {
                root_handle,
                subpath,
                ..
            } = &capability
            {
                handles.push(root_handle.clone());
                if let Some(subpath) = subpath {
                    subpaths.push(subpath.clone());
                }
            }
            let limited = grant.and_then(|grant| grant.limit(&capability));
            capabilities.push(limited.unwrap_or(capability));
        }

        let unmatched_argument_root = match (raw_argument_root, &argument_root) {
            (None, _) => false,
            (Some(_), None) => true,
            (Some(_), Some(root)) => !capabilities.iter().any(|capability| {
                matches!(
                    capability,
                    CapabilitySpec::FsRead { root_handle, .. }
                        | CapabilitySpec::FsWrite { root_handle, .. }
                        if root_handle == root
                )
            }),
        };

        handles.extend(argument_root);
        handles.sort();
        handles.dedup();

        Self {
            handles,
            path,
            subpaths,
            capabilities,
            unmatched_argument_root,
        }
    }
}

#[cfg(test)]
mod tests {
    use oms_contracts::FsConstraints;
    use serde_json::json;

    use super::*;

    #[test]
    fn resolved_call_keeps_declared_root_handle_immutable_on_mismatched_argument() {
        let required = vec![CapabilitySpec::FsRead {
            root_handle: ResourceHandleId::new("public").unwrap(),
            subpath: None,
            constraints: FsConstraints::default(),
        }];
        let mismatched = ResolvedCall::new(
            required.clone(),
            None,
            &json!({ "root_handle": "private", "rel_path": "secret.txt" }),
        );
        assert_eq!(
            mismatched.capabilities, required,
            "untrusted root_handle argument must NEVER overwrite declared FsRead root_handle"
        );
        assert!(mismatched.unmatched_argument_root);

        let invalid = ResolvedCall::new(
            required.clone(),
            None,
            &json!({ "root_handle": "", "rel_path": "secret.txt" }),
        );
        assert_eq!(invalid.capabilities, required);
        assert!(invalid.unmatched_argument_root);

        let matched = ResolvedCall::new(
            required.clone(),
            None,
            &json!({ "root_handle": "public", "rel_path": "ok.txt" }),
        );
        assert_eq!(matched.capabilities, required);
        assert!(!matched.unmatched_argument_root);
    }
}
