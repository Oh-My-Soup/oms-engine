//! Audited refinement bridge between `oms-contracts` semantic DTOs and the
//! Verus-verified `oms-kernel` executable reducer (RFC-0001 §3.1–§3.2, §4.3).
//!
//! All production decisions — turn-batch ordering, effect lifecycle transitions,
//! scheduling barriers, capability admission, delegation non-amplification,
//! TOCTOU-free `ApprovalBinding` revalidation, and contribution delivery states —
//! execute the exact verified `oms-kernel` code via this thin deterministic bridge.

use oms_contracts::{
    ArtifactDigest, AuthorizationBinding, BatchId, BranchId, CapabilityEpoch, CapabilitySpec,
    ContentDigest, DeliveryState, EffectId, EffectLifecycleState, ExecutionOwner, LeaseEpoch,
    LogicalCallId, PolicyEpoch, ProviderCallId, ResourceHandleId, SchedulingClass, SessionId,
    TurnId,
};
use oms_kernel::{
    self, ApprovalContext, AuthorityLayers, CapFlags, CapabilitySet, ContributionState, Digest256,
    EffectState, ErrorPayload, InvocationId, KernelError, ResourceId, ResourceScope, ToolId,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::RuntimeError;

// ============================================================================
// Deterministic Canonical Hashing & Digests
// ============================================================================

/// Compute raw 32-byte SHA-256 digest of `data`.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Hash arbitrary bytes into a verified `oms_kernel::Digest256`.
pub fn digest256_from_bytes(data: &[u8]) -> Digest256 {
    Digest256::from_bytes(&sha256_bytes(data))
}

/// Convert a validated 64-hex [`ContentDigest`] into a verified `oms_kernel::Digest256`.
pub fn digest256_from_content_digest(digest: &ContentDigest) -> Digest256 {
    if let Ok(decoded) = hex::decode(digest.as_hex()) {
        if decoded.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&decoded);
            return Digest256::from_bytes(&arr);
        }
    }
    digest256_from_bytes(digest.as_hex().as_bytes())
}

/// Convert a validated 64-hex [`ArtifactDigest`] into a verified `oms_kernel::Digest256`.
pub fn digest256_from_artifact_digest(digest: &ArtifactDigest) -> Digest256 {
    if let Ok(decoded) = hex::decode(digest.as_hex()) {
        if decoded.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&decoded);
            return Digest256::from_bytes(&arr);
        }
    }
    digest256_from_bytes(digest.as_hex().as_bytes())
}

/// Deterministically serialize a JSON value with recursively sorted object keys
/// so equivalent JSON objects always yield identical bytes while ANY argument
/// key, type, or value change alters the output digest.
pub fn canonical_json_bytes(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    write_canonical_json(value, &mut out);
    out
}

fn write_canonical_json(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(flag) => out.extend_from_slice(if *flag { b"true" } else { b"false" }),
        Value::Number(n) => out.extend_from_slice(n.to_string().as_bytes()),
        Value::String(text) => {
            if let Ok(encoded) = serde_json::to_vec(text) {
                out.extend_from_slice(&encoded);
            }
        }
        Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json(item, out);
            }
            out.push(b']');
        }
        Value::Object(map) => {
            out.push(b'{');
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for (idx, key) in keys.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                if let Ok(encoded_key) = serde_json::to_vec(key) {
                    out.extend_from_slice(&encoded_key);
                }
                out.push(b':');
                write_canonical_json(&map[key], out);
            }
            out.push(b'}');
        }
    }
}

/// Deterministically compute a [`ContentDigest`] over a JSON value using canonical key sorting.
pub fn content_digest_from_json(value: &Value) -> ContentDigest {
    ContentDigest::sha256_of(&canonical_json_bytes(value))
}

fn canonical_op_sha256(tool_name: &str, args_json: &Value) -> [u8; 32] {
    let args_bytes = canonical_json_bytes(args_json);
    let mut hasher = Sha256::new();
    hasher.update(b"oms-op:v1\0");
    hasher.update((tool_name.len() as u64).to_be_bytes());
    hasher.update(tool_name.as_bytes());
    hasher.update(b"\0");
    hasher.update((args_bytes.len() as u64).to_be_bytes());
    hasher.update(&args_bytes);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Deterministic SHA-256 [`ContentDigest`] for `(tool_name, args_json)`.
///
/// Any change to `tool_name` or ANY argument key/value changes the digest,
/// causing `oms_kernel::ApprovalBinding::revalidate` to fail with `ApprovalInvalidated`.
#[expect(
    clippy::expect_used,
    reason = "hex-encoding 32 bytes always yields the 64 lowercase hex characters from_hex accepts"
)]
pub fn canonical_op_content_digest(tool_name: &str, args_json: &Value) -> ContentDigest {
    let bytes = canonical_op_sha256(tool_name, args_json);
    ContentDigest::from_hex(hex::encode(bytes)).expect("32-byte sha256 produces 64 lowercase hex")
}

/// Deterministic verified `oms_kernel::Digest256` for `(tool_name, args_json)`.
///
/// Matches [`canonical_op_content_digest`] bit-for-bit.
pub fn canonical_op_digest(tool_name: &str, args_json: &Value) -> Digest256 {
    Digest256::from_bytes(&canonical_op_sha256(tool_name, args_json))
}

fn non_zero_digest_prefix(digest: &[u8; 32]) -> u64 {
    let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = *digest;
    let raw = u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
    if raw == 0 { 1 } else { raw }
}

fn hash_domain_u64(domain: &[u8], parts: &[&[u8]]) -> u64 {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    for part in parts {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
        hasher.update(b"\0");
    }
    non_zero_digest_prefix(&hasher.finalize().into())
}

/// Deterministic non-zero resource identifier bound into `ApprovalBinding` and `ResourceScope`.
///
/// Changing either `handle` or `path` alters the resulting `u64`.
pub fn canonical_resource_id(handle: &str, path: &str) -> u64 {
    hash_domain_u64(b"oms-resource:v1\0", &[handle.as_bytes(), path.as_bytes()])
}

/// Deterministic `oms_kernel::ResourceId` over a set of resolved [`ResourceHandleId`]s and
/// optional relative path for a single tool invocation.
pub fn canonical_resource_id_for_invocation(
    handles: &[ResourceHandleId],
    path: Option<&str>,
) -> ResourceId {
    let path_str = path.unwrap_or("");
    if handles.is_empty() {
        return if path_str.is_empty() {
            ResourceId::new(0)
        } else {
            ResourceId::new(canonical_resource_id("", path_str))
        };
    }
    if let [handle] = handles {
        return ResourceId::new(canonical_resource_id(handle.as_str(), path_str));
    }
    let mut sorted: Vec<&str> = handles.iter().map(ResourceHandleId::as_str).collect();
    sorted.sort_unstable();
    sorted.dedup();
    let mut hasher = Sha256::new();
    hasher.update(b"oms-resource-multi:v1\0");
    for handle in sorted {
        hasher.update((handle.len() as u64).to_be_bytes());
        hasher.update(handle.as_bytes());
        hasher.update(b"\0");
    }
    hasher.update((path_str.len() as u64).to_be_bytes());
    hasher.update(path_str.as_bytes());
    ResourceId::new(non_zero_digest_prefix(&hasher.finalize().into()))
}

/// Deterministic `oms_kernel::ToolId` derived from a tool's canonical string name.
pub fn canonical_tool_id(tool_name: &str) -> ToolId {
    ToolId::new(hash_domain_u64(b"oms-tool:v1\0", &[tool_name.as_bytes()]))
}

/// Deterministic native provider call ID hash for `oms_kernel::validate_native_correlation` (`B4`).
///
/// Returns `None` if `provider_call_id` is absent or whitespace-only, guaranteeing
/// `TurnBatch::propose_batch` rejects missing or duplicate native correlation IDs.
pub fn canonical_native_call_id(provider_call_id: Option<&ProviderCallId>) -> Option<u64> {
    let id = provider_call_id?;
    let trimmed = id.as_str().trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(hash_domain_u64(
        b"oms-native-call:v1\0",
        &[trimmed.as_bytes()],
    ))
}

/// Construct a validated `oms_kernel::ErrorPayload`, rejecting empty `code` or `message`.
pub fn checked_error_payload(
    error_code: u32,
    code: &str,
    message: &str,
) -> Result<ErrorPayload, KernelError> {
    let mut hasher = Sha256::new();
    hasher.update(b"oms-error:v1\0");
    hasher.update(error_code.to_be_bytes());
    hasher.update(code.as_bytes());
    hasher.update(b"\0");
    hasher.update(message.as_bytes());
    let digest = hasher.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&digest);
    ErrorPayload::from_slices(
        error_code,
        code.as_bytes(),
        message.as_bytes(),
        Digest256::from_bytes(&arr),
    )
}

/// Construct a guaranteed well-formed `oms_kernel::ErrorPayload`, substituting non-empty
/// defaults if either `code` or `message` is empty.
#[expect(
    clippy::expect_used,
    reason = "from_slices rejects only an empty code or message, and both are replaced above when empty"
)]
pub fn non_empty_error_payload(error_code: u32, code: &str, message: &str) -> ErrorPayload {
    let eff_code = if code.trim().is_empty() {
        "runtime_error"
    } else {
        code
    };
    let eff_msg = if message.trim().is_empty() {
        "unspecified runtime error"
    } else {
        message
    };
    checked_error_payload(error_code, eff_code, eff_msg)
        .expect("non-empty code and message always construct valid ErrorPayload")
}

// ============================================================================
// Audited 1-to-1 Typed Identifier & Enum Conversions
// ============================================================================

pub const fn to_kernel_session_id(id: SessionId) -> oms_kernel::SessionId {
    oms_kernel::SessionId::new(id.as_u64())
}

pub const fn to_kernel_branch_id(id: BranchId) -> oms_kernel::BranchId {
    oms_kernel::BranchId::new(id.as_u64())
}

pub const fn to_kernel_turn_id(id: TurnId) -> oms_kernel::TurnId {
    oms_kernel::TurnId::new(id.as_u64())
}

pub const fn to_kernel_batch_id(id: BatchId) -> oms_kernel::BatchId {
    oms_kernel::BatchId::new(id.as_u64())
}

pub const fn to_kernel_effect_id(id: EffectId) -> oms_kernel::EffectId {
    oms_kernel::EffectId::new(id.as_u64())
}

pub const fn to_kernel_logical_call_id(id: LogicalCallId) -> oms_kernel::LogicalCallId {
    oms_kernel::LogicalCallId::new(id.as_u64())
}

pub const fn from_kernel_logical_call_id(id: oms_kernel::LogicalCallId) -> LogicalCallId {
    LogicalCallId::new(id.as_u64())
}

pub const fn to_kernel_lease_epoch(epoch: LeaseEpoch) -> oms_kernel::LeaseEpoch {
    oms_kernel::LeaseEpoch::new(epoch.as_u64())
}

pub const fn to_kernel_policy_epoch(epoch: PolicyEpoch) -> oms_kernel::PolicyEpoch {
    oms_kernel::PolicyEpoch::new(epoch.as_u64())
}

pub const fn to_kernel_capability_epoch(epoch: CapabilityEpoch) -> oms_kernel::CapabilityEpoch {
    oms_kernel::CapabilityEpoch::new(epoch.as_u64())
}

pub const fn to_kernel_scheduling_class(class: SchedulingClass) -> oms_kernel::SchedulingClass {
    match class {
        SchedulingClass::Read => oms_kernel::SchedulingClass::Read,
        SchedulingClass::Write => oms_kernel::SchedulingClass::Write,
        SchedulingClass::Exec => oms_kernel::SchedulingClass::Exec,
    }
}

pub const fn to_kernel_execution_owner(owner: ExecutionOwner) -> oms_kernel::ExecutionOwner {
    match owner {
        ExecutionOwner::Host => oms_kernel::ExecutionOwner::Host,
        ExecutionOwner::Provider => oms_kernel::ExecutionOwner::Provider,
    }
}

pub const fn from_kernel_effect_state(state: EffectState) -> EffectLifecycleState {
    match state {
        EffectState::Proposed => EffectLifecycleState::Proposed,
        EffectState::Prepared => EffectLifecycleState::Prepared,
        EffectState::Authorized => EffectLifecycleState::Authorized,
        EffectState::DispatchCommitted => EffectLifecycleState::DispatchCommitted,
        EffectState::Dispatched => EffectLifecycleState::Dispatched,
        EffectState::Completed => EffectLifecycleState::Completed,
        EffectState::Failed => EffectLifecycleState::Failed,
        EffectState::Denied => EffectLifecycleState::Denied,
        EffectState::Cancelled => EffectLifecycleState::Cancelled,
        EffectState::OutcomeUnknown => EffectLifecycleState::OutcomeUnknown,
        EffectState::Recorded => EffectLifecycleState::Recorded,
    }
}

pub const fn from_kernel_contribution_state(state: ContributionState) -> DeliveryState {
    match state {
        ContributionState::Frozen => DeliveryState::Frozen,
        ContributionState::Submitted => DeliveryState::Submitted,
        ContributionState::Acknowledged => DeliveryState::Acknowledged,
        ContributionState::CanonicallyAdopted => DeliveryState::CanonicallyAdopted,
        ContributionState::NotDelivered => DeliveryState::NotDelivered,
        ContributionState::DeliveryUnknown => DeliveryState::DeliveryUnknown,
    }
}

// ============================================================================
// Capability & Approval Context Refinement
// ============================================================================

/// Map a single semantic [`CapabilitySpec`] into a verified `oms_kernel::CapabilitySet`.
pub fn capability_set_from_spec(spec: &CapabilitySpec) -> CapabilitySet {
    let mut flags = CapFlags::empty();
    let mut resource_scope = ResourceScope::Empty;
    let mut secret_scope = ResourceScope::Empty;

    match spec {
        CapabilitySpec::FsRead {
            root_handle,
            subpath,
            ..
        } => {
            flags.fs_read = true;
            let sub = subpath.as_ref().map_or("", |path| path.as_str());
            resource_scope =
                ResourceScope::Single(canonical_resource_id(root_handle.as_str(), sub));
        }
        CapabilitySpec::FsWrite {
            root_handle,
            subpath,
            ..
        } => {
            flags.fs_write = true;
            let sub = subpath.as_ref().map_or("", |path| path.as_str());
            resource_scope =
                ResourceScope::Single(canonical_resource_id(root_handle.as_str(), sub));
        }
        CapabilitySpec::ProcessSpawn {
            allowed_program_handles,
            allow_network,
        } => {
            flags.process_spawn = true;
            if *allow_network {
                flags.network_connect = true;
            }
            if let [program_handle] = allowed_program_handles.as_slice() {
                resource_scope =
                    ResourceScope::Single(canonical_resource_id(program_handle.as_str(), ""));
            } else if !allowed_program_handles.is_empty() {
                resource_scope = ResourceScope::Single(
                    canonical_resource_id_for_invocation(allowed_program_handles, None).as_u64(),
                );
            }
        }
        CapabilitySpec::NetworkConnect { origin, .. } => {
            flags.network_connect = true;
            resource_scope = ResourceScope::Single(canonical_resource_id("origin", origin));
        }
        CapabilitySpec::SecretUse {
            secret_handle,
            destination_origin,
            ..
        } => {
            flags.secret_use = true;
            secret_scope = ResourceScope::Single(canonical_resource_id(secret_handle.as_str(), ""));
            if !destination_origin.is_empty() {
                resource_scope =
                    ResourceScope::Single(canonical_resource_id("origin", destination_origin));
            }
        }
        CapabilitySpec::SessionRead { session_scope } => {
            flags.session_read = true;
            if let Some(sid) = session_scope {
                resource_scope = ResourceScope::Single(canonical_resource_id(
                    "session",
                    &sid.as_u64().to_string(),
                ));
            }
        }
        CapabilitySpec::SessionAppend { session_scope } => {
            flags.session_append = true;
            if let Some(sid) = session_scope {
                resource_scope = ResourceScope::Single(canonical_resource_id(
                    "session",
                    &sid.as_u64().to_string(),
                ));
            }
        }
        CapabilitySpec::ArtifactRead { artifact_scope } => {
            flags.artifact_read = true;
            if let Some(scope) = artifact_scope {
                resource_scope = ResourceScope::Single(canonical_resource_id("artifact", scope));
            }
        }
        CapabilitySpec::Delegate { .. } => {
            flags.delegate = true;
        }
    }

    CapabilitySet {
        flags,
        resource_scope,
        secret_scope,
    }
}

/// Map a list of [`CapabilitySpec`]s into one `oms_kernel::CapabilitySet` per required spec
/// (or `[CapabilitySet::empty()]` if empty), so every distinct resource requirement is
/// independently checked against `G_effective` via `oms_kernel::admit_capability`.
pub fn capability_sets_from_specs(specs: &[CapabilitySpec]) -> Vec<CapabilitySet> {
    if specs.is_empty() {
        return vec![CapabilitySet::empty()];
    }
    specs.iter().map(capability_set_from_spec).collect()
}

/// Construct the exact 10-field `oms_kernel::ApprovalContext` from an
/// [`AuthorizationBinding`] DTO and optional concrete relative path.
pub fn approval_context_from_binding(
    binding: &AuthorizationBinding,
    resolved_path: Option<&str>,
) -> ApprovalContext {
    ApprovalContext {
        module_digest_id: digest256_from_artifact_digest(&binding.module_digest),
        tool_id: canonical_tool_id(&binding.tool_id),
        finalized_op_digest: digest256_from_content_digest(&binding.finalized_op_digest),
        resolved_resource_id: canonical_resource_id_for_invocation(
            &binding.resolved_resource_ids,
            resolved_path,
        ),
        invocation_id: InvocationId::new(binding.logical_call_id.as_u64()),
        session_id: to_kernel_session_id(binding.session_id),
        branch_id: to_kernel_branch_id(binding.branch_id),
        lease_epoch: to_kernel_lease_epoch(binding.lease_epoch),
        policy_epoch: to_kernel_policy_epoch(binding.policy_epoch),
        capability_epoch: to_kernel_capability_epoch(binding.capability_epoch),
    }
}

/// Convenience `AuthorityLayers` where all 6 layers permit all flags and scopes.
///
/// Useful for trusted local interactive sessions or unit tests where policy rules
/// govern approval prompts separately.
pub const fn unbounded_authority_layers() -> AuthorityLayers {
    AuthorityLayers {
        admin: CapabilitySet::unbounded(),
        user: CapabilitySet::unbounded(),
        module: CapabilitySet::unbounded(),
        session: CapabilitySet::unbounded(),
        parent: CapabilitySet::unbounded(),
        invocation: CapabilitySet::unbounded(),
    }
}

/// Convenience `AuthorityLayers` granting strictly `fs_read` scoped to `root_handle`.
pub fn readonly_workspace_authority_layers(root_handle: &ResourceHandleId) -> AuthorityLayers {
    let mut flags = CapFlags::empty();
    flags.fs_read = true;
    let cap = CapabilitySet {
        flags,
        resource_scope: ResourceScope::Single(canonical_resource_id(root_handle.as_str(), "")),
        secret_scope: ResourceScope::Empty,
    };
    AuthorityLayers {
        admin: CapabilitySet::unbounded(),
        user: cap,
        module: cap,
        session: cap,
        parent: CapabilitySet::unbounded(),
        invocation: CapabilitySet::unbounded(),
    }
}

/// Narrow the `configured` layers of a session for one capability that a call requests.
///
/// The `module` layer keeps only the part of the host grant that covers the request, and nothing
/// if `granted` is false. `ResourceScope` holds a single resource, so a grant of several
/// capabilities is applied to one request at a time. The `invocation` layer keeps only what the
/// call resolved to.
pub fn authority_layers_for_request(
    configured: &AuthorityLayers,
    requested: &CapabilitySet,
    granted: bool,
) -> AuthorityLayers {
    AuthorityLayers {
        module: if granted {
            configured.module.intersect(requested)
        } else {
            CapabilitySet::empty()
        },
        invocation: configured.invocation.intersect(requested),
        ..*configured
    }
}

// ============================================================================
// Delegation Non-Amplification Helpers (RFC-0001 §4.3, Scenario 6)
// ============================================================================

/// Enforce delegation non-amplification (`G_child ⊆ G_parent`) via the Verus-verified
/// `oms_kernel::delegate_capabilities` function (RFC-0001 Scenario 6).
///
/// Rejects with:
/// - [`RuntimeError::DelegationDenied`] if `parent` does not hold `delegate` permission.
/// - [`RuntimeError::AuthorityAmplification`] if `requested_child` requests any capability
///   flag or resource/secret scope broader than `parent`.
pub fn delegate_subagent_authority(
    parent: &CapabilitySet,
    requested_child: &CapabilitySet,
) -> Result<CapabilitySet, RuntimeError> {
    oms_kernel::delegate_capabilities(parent, requested_child).map_err(RuntimeError::from)
}

/// Derive attenuated child [`AuthorityLayers`] from a parent's [`AuthorityLayers`] via
/// `oms_kernel::delegate_capabilities`.
///
/// Guarantees `child_layers.effective() ⊆ parent_layers.effective()`.
pub fn delegate_subagent_layers(
    parent_layers: &AuthorityLayers,
    requested_child: &CapabilitySet,
) -> Result<AuthorityLayers, RuntimeError> {
    let parent_effective = parent_layers.effective();
    let delegated = delegate_subagent_authority(&parent_effective, requested_child)?;
    Ok(AuthorityLayers {
        admin: parent_layers.admin,
        user: parent_layers.user,
        module: parent_layers.module,
        session: delegated,
        parent: parent_effective,
        invocation: CapabilitySet::unbounded(),
    })
}

/// Strictly attenuate a parent [`CapabilitySet`] by stripping `strip_flags` via
/// `oms_kernel::delegate_strict_attenuate`, proving `G_child ⊂ G_parent`.
pub fn delegate_subagent_strict_attenuate(
    parent: &CapabilitySet,
    strip_flags: &CapFlags,
) -> Result<CapabilitySet, RuntimeError> {
    oms_kernel::delegate_strict_attenuate(parent, strip_flags).map_err(RuntimeError::from)
}

// ============================================================================
// Pure Zero-I/O JSON Schema Validator (`Proposed -> Prepared`)
// ============================================================================

/// Validate untrusted JSON tool arguments against a tool descriptor's `input_schema_json`
/// prior to `Proposed -> Prepared` with zero external I/O (RFC-0001 §2.2, `B3`).
pub fn validate_json_schema(schema: &Value, instance: &Value) -> Result<(), String> {
    let Some(schema_obj) = schema.as_object() else {
        return Ok(());
    };

    // 1. Validate `type`.
    if let Some(expected_type) = schema_obj.get("type").and_then(Value::as_str) {
        let type_ok = match expected_type {
            "object" => instance.is_object(),
            "array" => instance.is_array(),
            "string" => instance.is_string(),
            "boolean" => instance.is_boolean(),
            "null" => instance.is_null(),
            "integer" => instance.as_i64().is_some() || instance.as_u64().is_some(),
            "number" => instance.is_number(),
            _ => true,
        };
        if !type_ok {
            return Err(format!("expected JSON type `{expected_type}`"));
        }
    }

    // 2. Validate `enum`.
    if let Some(allowed) = schema_obj.get("enum").and_then(Value::as_array) {
        if !allowed.iter().any(|candidate| candidate == instance) {
            return Err("value is not in allowed enum set".to_owned());
        }
    }

    // 3. String constraints (`minLength`, `maxLength`).
    if let Some(text) = instance.as_str() {
        let char_len = text.chars().count();
        if let Some(min_len) = schema_obj.get("minLength").and_then(Value::as_u64) {
            if (char_len as u64) < min_len {
                return Err(format!(
                    "string length {char_len} is less than minLength {min_len}"
                ));
            }
        }
        if let Some(max_len) = schema_obj.get("maxLength").and_then(Value::as_u64) {
            if (char_len as u64) > max_len {
                return Err(format!(
                    "string length {char_len} exceeds maxLength {max_len}"
                ));
            }
        }
    }

    // 4. Numeric constraints (`minimum`, `maximum`).
    if let Some(num) = instance.as_f64() {
        if let Some(min) = schema_obj.get("minimum").and_then(Value::as_f64) {
            if num < min {
                return Err(format!("number {num} is less than minimum {min}"));
            }
        }
        if let Some(max) = schema_obj.get("maximum").and_then(Value::as_f64) {
            if num > max {
                return Err(format!("number {num} exceeds maximum {max}"));
            }
        }
    }

    // 5. Object constraints (`required`, `properties`, `additionalProperties`).
    if let Some(obj) = instance.as_object() {
        if let Some(required) = schema_obj.get("required").and_then(Value::as_array) {
            for req in required {
                if let Some(field) = req.as_str() {
                    if !obj.contains_key(field) {
                        return Err(format!("missing required property `{field}`"));
                    }
                }
            }
        }

        let props = schema_obj.get("properties").and_then(Value::as_object);
        let forbid_additional = schema_obj
            .get("additionalProperties")
            .and_then(Value::as_bool)
            == Some(false);

        for (key, val) in obj {
            if let Some(prop_map) = props {
                if let Some(prop_schema) = prop_map.get(key) {
                    validate_json_schema(prop_schema, val)
                        .map_err(|error| format!("property `{key}`: {error}"))?;
                } else if forbid_additional {
                    return Err(format!("unexpected additional property `{key}`"));
                }
            } else if forbid_additional {
                return Err(format!("unexpected additional property `{key}`"));
            }
        }
    }

    // 6. Array `items` validation.
    if let Some(arr) = instance.as_array() {
        if let Some(item_schema) = schema_obj.get("items") {
            for (idx, item) in arr.iter().enumerate() {
                validate_json_schema(item_schema, item)
                    .map_err(|error| format!("item[{idx}]: {error}"))?;
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use oms_contracts::FsConstraints;
    use oms_kernel::{ApprovalBinding, ApprovalChannel};
    use serde_json::json;

    use super::*;

    #[test]
    fn canonical_op_digest_is_key_order_invariant_and_arg_sensitive() {
        let original = json!({ "b": 2, "a": { "y": true, "x": "hello" } });
        let reordered = json!({ "a": { "x": "hello", "y": true }, "b": 2 });
        let changed = json!({ "a": { "x": "world", "y": true }, "b": 2 });

        assert_eq!(
            canonical_op_digest("read_file", &original),
            canonical_op_digest("read_file", &reordered)
        );
        assert_ne!(
            canonical_op_digest("read_file", &original),
            canonical_op_digest("read_file", &changed)
        );
        assert_ne!(
            canonical_op_digest("read_file", &original),
            canonical_op_digest("list_dir", &original)
        );
    }

    #[test]
    fn approval_binding_invalidates_on_any_arg_resource_or_epoch_change() {
        let ws = ResourceHandleId::new("ws-root").unwrap();
        let binding_dto = AuthorizationBinding {
            module_digest: ArtifactDigest::sha256_of(b"mod-v1"),
            tool_id: "read_file".to_owned(),
            finalized_op_digest: canonical_op_content_digest(
                "read_file",
                &json!({ "root_handle": "ws-root", "path": "a.txt" }),
            ),
            resolved_resource_ids: vec![ws.clone()],
            logical_call_id: LogicalCallId::new(1),
            session_id: SessionId::new(10),
            branch_id: BranchId::new(1),
            lease_epoch: LeaseEpoch::new(1),
            policy_epoch: PolicyEpoch::new(1),
            capability_epoch: CapabilityEpoch::new(1),
        };

        let ctx_ok = approval_context_from_binding(&binding_dto, Some("a.txt"));
        assert!(matches!(
            ApprovalBinding::mint(ApprovalChannel::FrontendExtension, ctx_ok),
            Err(KernelError::UntrustedApprovalChannel)
        ));
        let approved =
            ApprovalBinding::mint(ApprovalChannel::TrustedApprovalUi, ctx_ok).expect("mint ok");
        assert!(approved.revalidate(&ctx_ok).is_ok());

        // Path mutation alters resource_id -> ApprovalInvalidated!
        let ctx_other_path = approval_context_from_binding(&binding_dto, Some("b.txt"));
        assert_eq!(
            approved.revalidate(&ctx_other_path),
            Err(KernelError::ApprovalInvalidated)
        );

        // Argument mutation alters finalized_op_digest -> ApprovalInvalidated!
        let mut mutated_args = binding_dto.clone();
        mutated_args.finalized_op_digest = canonical_op_content_digest(
            "read_file",
            &json!({ "root_handle": "ws-root", "path": "a.txt", "max_bytes": 10 }),
        );
        let ctx_mut_args = approval_context_from_binding(&mutated_args, Some("a.txt"));
        assert_eq!(
            approved.revalidate(&ctx_mut_args),
            Err(KernelError::ApprovalInvalidated)
        );

        // Lease epoch advance -> ApprovalInvalidated!
        let mut stale_lease = binding_dto;
        stale_lease.lease_epoch = LeaseEpoch::new(2);
        let ctx_stale_lease = approval_context_from_binding(&stale_lease, Some("a.txt"));
        assert_eq!(
            approved.revalidate(&ctx_stale_lease),
            Err(KernelError::ApprovalInvalidated)
        );
    }

    #[test]
    fn a_request_gets_only_what_every_layer_and_the_grant_allow() {
        let request = |root: &str| {
            capability_set_from_spec(&CapabilitySpec::FsRead {
                root_handle: ResourceHandleId::new(root).unwrap(),
                subpath: None,
                constraints: FsConstraints::default(),
            })
        };
        let admits = |requested: &CapabilitySet, granted: bool| {
            let workspace = ResourceHandleId::new("workspace").unwrap();
            let configured = readonly_workspace_authority_layers(&workspace);
            let layers = authority_layers_for_request(&configured, requested, granted);
            assert!(layers.effective().subset_of(&configured.effective()));
            oms_kernel::admit_capability(&layers, requested).is_ok()
        };
        assert!(admits(&request("workspace"), true));
        assert!(!admits(&request("workspace"), false));
        assert!(!admits(&request("other"), true));
    }

    #[test]
    fn json_schema_validator_checks_required_types_and_additional_properties() {
        let schema = json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["path"],
            "properties": {
                "path": { "type": "string", "minLength": 1 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 100 }
            }
        });

        assert!(validate_json_schema(&schema, &json!({ "path": "a.txt", "limit": 10 })).is_ok());
        assert!(validate_json_schema(&schema, &json!({})).is_err());
        assert!(validate_json_schema(&schema, &json!({ "path": "" })).is_err());
        assert!(validate_json_schema(&schema, &json!({ "path": "a.txt", "extra": true })).is_err());
        assert!(validate_json_schema(&schema, &json!({ "path": "a.txt", "limit": 0 })).is_err());
    }
}
