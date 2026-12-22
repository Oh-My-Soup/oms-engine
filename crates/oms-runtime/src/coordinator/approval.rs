//! Approval policy, the built-in approval channels and the resources that a call is approved for.

use std::collections::BTreeSet;

use async_trait::async_trait;
use oms_contracts::{
    ApprovalDecision, ApprovalRequest, ApprovalSeverity, AuthorizationBinding, CapabilitySpec,
    RelativeResourcePath, ResourceHandleId,
};
use oms_kernel::{
    ApprovalBinding, ApprovalChannel, ApprovalMode, DenyReason, PolicyDecision, PolicyEvalInput,
    admit_capability, evaluate_policy,
};
use oms_sdk::{SdkError, TrustedApprovalChannel};
use serde_json::Value;

use super::session::{SessionCoordinator, now_unix_ms};
use crate::{
    error::RuntimeError,
    kernel_bridge::{
        approval_context_from_binding, canonical_op_content_digest, capability_sets_from_specs,
    },
};

/// Trusted approval channel that approves every request bound strictly to its exact
/// [`AuthorizationBinding`]. Useful for automated workflows and tests.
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
    /// Restricted path prefixes that ALWAYS force an uncacheable prompt (even under `Yolo`).
    pub restricted_paths: Vec<String>,
    /// Tools subject to hard `ToolDeny` (precedes everything).
    pub denied_tools: BTreeSet<String>,
    /// Tools subject to hard `UserDeny` (precedes capability check and `RestrictedFolder`).
    pub user_denied_tools: BTreeSet<String>,
    /// Minimum [`ApprovalSeverity`] that triggers an interactive approval prompt under `Default` mode.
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
            denied_tools: BTreeSet::new(),
            user_denied_tools: BTreeSet::new(),
            prompt_severity_threshold: ApprovalSeverity::Medium,
            reauthorize_on_invalidation: false,
        }
    }
}

impl SessionCoordinator {
    pub(super) fn evaluate_kernel_policy_and_caps(
        &self,
        tool_name: &str,
        severity: ApprovalSeverity,
        effective_caps: &[CapabilitySpec],
        resolved_handles: &[ResourceHandleId],
        resolved_path: Option<&str>,
    ) -> PolicyDecision {
        let tool_deny = self.approval_policy.denied_tools.contains(tool_name);
        let user_deny = self.approval_policy.user_denied_tools.contains(tool_name);
        let restricted_folder = is_restricted_target(
            &self.approval_policy.restricted_paths,
            resolved_handles,
            resolved_path,
        );
        let requires_prompt = severity >= self.approval_policy.prompt_severity_threshold;

        let cap_sets = capability_sets_from_specs(effective_caps);
        let mut combined = PolicyDecision::Allow;

        for requested in cap_sets {
            let decision = evaluate_policy(&PolicyEvalInput {
                layers: self.authority_layers,
                requested,
                tool_deny,
                user_deny,
                restricted_folder,
                requires_prompt,
                approval_mode: self.approval_policy.mode,
            });
            match decision {
                PolicyDecision::Deny { reason } => return PolicyDecision::Deny { reason },
                PolicyDecision::Prompt {
                    cacheable,
                    extension_answerable,
                } => {
                    // Explicit defense-in-depth verification via `admit_capability`.
                    if admit_capability(&self.authority_layers, &requested).is_err() {
                        return PolicyDecision::Deny {
                            reason: DenyReason::CapabilityDenied,
                        };
                    }
                    combined = match combined {
                        PolicyDecision::Prompt {
                            cacheable: prev_cacheable,
                            ..
                        } => PolicyDecision::Prompt {
                            cacheable: prev_cacheable && cacheable,
                            extension_answerable: false,
                        },
                        _ => PolicyDecision::Prompt {
                            cacheable,
                            extension_answerable,
                        },
                    };
                }
                PolicyDecision::Allow => {
                    if admit_capability(&self.authority_layers, &requested).is_err() {
                        return PolicyDecision::Deny {
                            reason: DenyReason::CapabilityDenied,
                        };
                    }
                }
            }
        }

        combined
    }
}

pub(super) fn resolve_invocation_resources(
    descriptor: &oms_contracts::ToolDescriptor,
    args_json: &Value,
) -> (Vec<ResourceHandleId>, Option<String>, Vec<CapabilitySpec>) {
    let arg_root_handle = args_json
        .get("root_handle")
        .and_then(Value::as_str)
        .and_then(|raw| ResourceHandleId::new(raw).ok());

    let arg_path = args_json
        .get("path")
        .or_else(|| args_json.get("rel_path"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    let mut handles: Vec<ResourceHandleId> = Vec::new();
    let mut effective_caps: Vec<CapabilitySpec> =
        Vec::with_capacity(descriptor.required_capabilities.len());

    for cap in &descriptor.required_capabilities {
        let resolved_cap = match cap {
            CapabilitySpec::FsRead {
                root_handle,
                subpath,
                constraints,
            } => {
                let effective_root = arg_root_handle
                    .clone()
                    .unwrap_or_else(|| root_handle.clone());
                handles.push(effective_root.clone());
                CapabilitySpec::FsRead {
                    root_handle: effective_root,
                    subpath: subpath.clone(),
                    constraints: constraints.clone(),
                }
            }
            CapabilitySpec::FsWrite {
                root_handle,
                subpath,
                max_write_bytes,
            } => {
                let effective_root = arg_root_handle
                    .clone()
                    .unwrap_or_else(|| root_handle.clone());
                handles.push(effective_root.clone());
                CapabilitySpec::FsWrite {
                    root_handle: effective_root,
                    subpath: subpath.clone(),
                    max_write_bytes: *max_write_bytes,
                }
            }
            other => other.clone(),
        };
        effective_caps.push(resolved_cap);
    }

    if let Some(root_handle) = arg_root_handle {
        if !handles.contains(&root_handle) {
            handles.push(root_handle);
        }
    }

    handles.sort();
    handles.dedup();
    (handles, arg_path, effective_caps)
}

fn canonicalize_restricted_path(raw: &str) -> Option<RelativeResourcePath> {
    if raw.bytes().any(|byte| byte == 0) || raw.starts_with('/') || raw.contains('\\') {
        return None;
    }
    if matches!(raw.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic()) {
        return None;
    }
    let mut clean: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        clean.push(seg);
    }
    let joined = clean.join("/");
    RelativeResourcePath::parse(&joined).ok()
}

fn is_restricted_target(
    restricted_paths: &[String],
    handles: &[ResourceHandleId],
    path: Option<&str>,
) -> bool {
    if restricted_paths.is_empty() {
        return false;
    }

    let normalized_target = match path {
        Some(raw_path) => match canonicalize_restricted_path(raw_path) {
            Some(norm) => Some(norm),
            // Any `..`, absolute path, backslash, NUL, or unparseable path fails closed as restricted!
            None => return true,
        },
        None => None,
    };

    for restricted in restricted_paths {
        if let Some(ref target) = normalized_target {
            let Some(norm_restricted) = canonicalize_restricted_path(restricted) else {
                return true;
            };
            let target_path = target.as_str();
            let prefix = norm_restricted.as_str();
            if prefix.is_empty()
                || target_path == prefix
                || target_path.starts_with(&format!("{prefix}/"))
            {
                return true;
            }
        }
        for handle in handles {
            if handle.as_str() == restricted {
                return true;
            }
        }
    }
    false
}

/// Standalone audited helper for testing/verifying post-approval argument or resource mutation
/// directly against `oms_kernel::ApprovalBinding::revalidate` (RFC-0001 Scenario 5).
pub fn revalidate_approval_for_args(
    approved_binding: &ApprovalBinding,
    original_contract_binding: &AuthorizationBinding,
    new_args_json: &Value,
    resolved_path: Option<&str>,
    live_epochs: oms_security_runtime::LiveEpochs,
) -> Result<(), RuntimeError> {
    let updated_contract = AuthorizationBinding {
        finalized_op_digest: canonical_op_content_digest(
            &original_contract_binding.tool_id,
            new_args_json,
        ),
        lease_epoch: live_epochs.lease_epoch,
        policy_epoch: live_epochs.policy_epoch,
        capability_epoch: live_epochs.capability_epoch,
        ..original_contract_binding.clone()
    };
    let updated_ctx = approval_context_from_binding(&updated_contract, resolved_path);
    approved_binding
        .revalidate(&updated_ctx)
        .map_err(RuntimeError::from)
}

/// Convenience helper for minting a verified `oms_kernel::ApprovalBinding` from a contract
/// [`AuthorizationBinding`] over an explicit [`ApprovalChannel`].
pub fn mint_kernel_approval(
    channel: ApprovalChannel,
    binding: &AuthorizationBinding,
    resolved_path: Option<&str>,
) -> Result<ApprovalBinding, RuntimeError> {
    let ctx = approval_context_from_binding(binding, resolved_path);
    ApprovalBinding::mint(channel, ctx).map_err(RuntimeError::from)
}
