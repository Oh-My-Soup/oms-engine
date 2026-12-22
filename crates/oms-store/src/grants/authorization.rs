//! Decides whether a stored grant authorizes a module in a context.

use oms_contracts::{CapabilitySpec, ExecutionContextScope, ModuleIdentity, PolicyEpoch};
use rusqlite::{OptionalExtension, params};

use super::{
    capability_containment::capability_is_satisfied_by,
    context_scope::execution_context_key,
    grant_record::{GrantCheck, HostGrantRecord},
    grant_store::{HostGrantStore, decode_grant_row},
};
use crate::{clock::now_unix_ms, error::StoreError};

impl HostGrantStore {
    /// Evaluate whether `identity` is explicitly authorized in `context` at `policy_epoch`
    /// for all `requested` capabilities (RFC-0001 §5.2, R21, B5, Scenario 14).
    ///
    /// - Requires an exact match on `(store_trust_root_id, publisher_id, module_id, version,
    ///   target_triple, transport, artifact_digest, execution_context_scope, policy_epoch)`.
    /// - A grant approved in `UserGlobal` or `Project("/a")` NEVER authorizes `Project("/b")`;
    ///   instead returns [`GrantCheck::CrossContextGrantDenied`].
    /// - Changing `store_trust_root_id`, `publisher_id`, or `artifact_digest` NEVER inherits
    ///   prior grants.
    pub fn is_authorized(
        &self,
        identity: &ModuleIdentity,
        context: &ExecutionContextScope,
        requested: &[CapabilitySpec],
        policy_epoch: PolicyEpoch,
    ) -> Result<GrantCheck, StoreError> {
        let context_key = execution_context_key(context);
        let now_ms = now_unix_ms();

        let conn = self.lock_conn();
        let maybe_record: Option<HostGrantRecord> = conn
            .query_row(
                "
                SELECT grant_id,
                       store_trust_root_id,
                       publisher_id,
                       module_id,
                       version,
                       target_triple,
                       transport,
                       artifact_digest,
                       execution_context_json,
                       capability_grants_json,
                       policy_epoch,
                       capability_epoch,
                       approved_at,
                       expires_at_unix_ms,
                       revoked_at
                  FROM host_grants
                 WHERE store_trust_root_id = ?1
                   AND publisher_id = ?2
                   AND module_id = ?3
                   AND artifact_digest = ?4
                   AND execution_context_key = ?5
                   AND revoked_at IS NULL
                ",
                params![
                    identity.store_trust_root_id.as_str(),
                    identity.publisher_id.as_str(),
                    identity.module_id.as_str(),
                    identity.artifact_digest.as_hex(),
                    context_key,
                ],
                decode_grant_row,
            )
            .optional()?
            .transpose()?;

        if let Some(record) = maybe_record {
            // Verify full cryptographic identity equality (no version/target/transport drift).
            if &record.identity != identity {
                return Ok(GrantCheck::Denied {
                    reason:
                        "module identity metadata (version/target/transport) does not match grant"
                            .to_owned(),
                    missing_capabilities: requested.to_vec(),
                });
            }

            if let Some(exp) = record.expires_at_unix_ms {
                if now_ms >= exp {
                    return Ok(GrantCheck::Denied {
                        reason: format!("grant '{}' expired at {exp}ms", record.grant_id),
                        missing_capabilities: requested.to_vec(),
                    });
                }
            }

            if record.policy_epoch != policy_epoch {
                return Ok(GrantCheck::Denied {
                    reason: format!(
                        "stale policy_epoch: grant bound to {}, current policy requires {}",
                        record.policy_epoch, policy_epoch
                    ),
                    missing_capabilities: requested.to_vec(),
                });
            }

            let missing: Vec<CapabilitySpec> = requested
                .iter()
                .filter(|req| !capability_is_satisfied_by(req, &record.capabilities))
                .cloned()
                .collect();

            if missing.is_empty() {
                return Ok(GrantCheck::Authorized { grant: record });
            }

            return Ok(GrantCheck::Denied {
                reason: format!(
                    "{} requested capability(ies) exceed local grant in this context",
                    missing.len()
                ),
                missing_capabilities: missing,
            });
        }

        // No grant in the requested context. Check whether grants exist for this exact
        // artifact in *other* contexts so we explicitly surface CrossContextGrantDenied (B5 / Scenario 14).
        let mut stmt = conn.prepare(
            "
            SELECT execution_context_json, expires_at_unix_ms
              FROM host_grants
             WHERE store_trust_root_id = ?1
               AND publisher_id = ?2
               AND module_id = ?3
               AND artifact_digest = ?4
               AND execution_context_key != ?5
               AND revoked_at IS NULL
             ORDER BY approved_at ASC
            ",
        )?;

        let mut other_contexts = Vec::new();
        let rows = stmt.query_map(
            params![
                identity.store_trust_root_id.as_str(),
                identity.publisher_id.as_str(),
                identity.module_id.as_str(),
                identity.artifact_digest.as_hex(),
                context_key,
            ],
            |row| {
                let ctx_json: String = row.get(0)?;
                let exp: Option<i64> = row.get(1)?;
                Ok((ctx_json, exp))
            },
        )?;

        for row in rows {
            let (ctx_json, exp) = row?;
            if let Some(exp_i64) = exp {
                if u64::try_from(exp_i64).is_ok_and(|exp_ms| now_ms >= exp_ms) {
                    continue;
                }
            }
            let scope: ExecutionContextScope = serde_json::from_str(&ctx_json)?;
            other_contexts.push(scope);
        }

        if !other_contexts.is_empty() {
            return Ok(GrantCheck::CrossContextGrantDenied {
                requested_context: context.clone(),
                granted_contexts: other_contexts,
            });
        }

        Ok(GrantCheck::Denied {
            reason: "no local host grant exists for this cryptographic module identity and context"
                .to_owned(),
            missing_capabilities: requested.to_vec(),
        })
    }

    /// Enforce authorization, converting [`GrantCheck::CrossContextGrantDenied`] into
    /// [`StoreError::CrossContextGrantDenied`] and [`GrantCheck::Denied`] into
    /// [`StoreError::GrantDenied`].
    pub fn require_authorized(
        &self,
        identity: &ModuleIdentity,
        context: &ExecutionContextScope,
        requested: &[CapabilitySpec],
        policy_epoch: PolicyEpoch,
    ) -> Result<HostGrantRecord, StoreError> {
        match self.is_authorized(identity, context, requested, policy_epoch)? {
            GrantCheck::Authorized { grant } => Ok(grant),
            GrantCheck::CrossContextGrantDenied {
                requested_context,
                granted_contexts,
            } => Err(StoreError::CrossContextGrantDenied {
                module_id: identity.module_id.as_str().to_owned(),
                requested_context: execution_context_key(&requested_context),
                granted_contexts: granted_contexts.iter().map(execution_context_key).collect(),
            }),
            GrantCheck::Denied { reason, .. } => Err(StoreError::GrantDenied {
                module_id: identity.module_id.as_str().to_owned(),
                reason,
            }),
        }
    }
}
