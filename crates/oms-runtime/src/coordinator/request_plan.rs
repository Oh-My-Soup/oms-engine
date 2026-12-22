//! The stored form of a frozen request plan (RFC-0001 §2.1, §2.2 rule 1).
//!
//! The record names transcript messages by entry ID, replay attachments by digest and the tool
//! list by blob, because each request repeats nearly all of them.

use std::collections::HashMap;

use oms_contracts::{
    BlobRef, CanonicalMessage, ContentDigest, EffectId, MessageRole, ProviderRequestPlan,
};
use oms_sdk::SessionStore;
use oms_storage_sqlite::{blob_ref_for_digest, session_blob_scope};
use serde_json::Value;

use super::session::SessionCoordinator;
use crate::{
    error::RuntimeError,
    kernel_bridge::{canonical_json_bytes, content_digest_from_json},
};

/// Journal key that holds the blob of the stored plan.
pub(super) const REQUEST_PLAN_REF: &str = "request_plan_ref";

const TOOLS_REF: &str = "tools_ref";

/// A plan that is ready to be stored with its dispatch entry.
pub(super) struct StoredPlan {
    pub(super) plan_ref: BlobRef,
    pub(super) blobs: Vec<Vec<u8>>,
}

/// The copy of a transcript message that a provider gets. Contributions are resolved from
/// `ProviderRequestPlan::rendered_contributions`, so assistant messages lose their receipts.
pub(super) fn project_message(message: &CanonicalMessage) -> CanonicalMessage {
    CanonicalMessage {
        entry_id: message.entry_id,
        parent_entry_id: message.parent_entry_id,
        turn_id: message.turn_id,
        role: message.role,
        content: message.content.clone(),
        created_at_unix_ms: message.created_at_unix_ms,
        injection_receipts: if message.role == MessageRole::Assistant {
            Vec::new()
        } else {
            message.injection_receipts.clone()
        },
    }
}

fn is_projection_of(projected: &CanonicalMessage, message: &CanonicalMessage) -> bool {
    projected.parent_entry_id == message.parent_entry_id
        && projected.turn_id == message.turn_id
        && projected.role == message.role
        && projected.created_at_unix_ms == message.created_at_unix_ms
        && projected.content == message.content
        && ((message.role == MessageRole::Assistant && projected.injection_receipts.is_empty())
            || projected.injection_receipts == message.injection_receipts)
}

/// Placeholder digest of a plan that is not complete yet.
pub(super) fn unsealed_digest() -> ContentDigest {
    ContentDigest::sha256_of(b"pending")
}

/// Set `plan_digest` to the digest of everything else in the plan, and return the plan as JSON
/// without that digest.
pub(super) fn seal_plan(plan: &mut ProviderRequestPlan) -> Result<Value, RuntimeError> {
    plan.plan_digest = unsealed_digest();
    let plan_json = serde_json::to_value(&*plan)?;
    plan.plan_digest = content_digest_from_json(&plan_json);
    Ok(plan_json)
}

impl SessionCoordinator {
    /// Turn a sealed plan into the record that is stored before the request is sent.
    pub(super) fn stored_request_plan(
        &self,
        plan: &ProviderRequestPlan,
        mut plan_json: Value,
    ) -> Result<StoredPlan, RuntimeError> {
        let Some(record) = plan_json.as_object_mut() else {
            return Err(RuntimeError::Internal(
                "a request plan must serialize to a JSON object".to_owned(),
            ));
        };
        let messages = plan
            .messages
            .iter()
            .map(|message| match self.transcript_message(message.entry_id) {
                Some(stored) if is_projection_of(message, stored) => {
                    Ok(Value::from(message.entry_id))
                }
                _ => serde_json::to_value(message),
            })
            .collect::<Result<Vec<Value>, _>>()?;
        record.insert("messages".to_owned(), Value::Array(messages));

        if let Some(Value::Array(attachments)) = record.get_mut("replay_attachments") {
            for attachment in attachments {
                *attachment = Value::from(content_digest_from_json(attachment).as_hex());
            }
        }

        let tools = record.remove("tools").unwrap_or(Value::Null);
        let tools_bytes = canonical_json_bytes(&self.redact_json_value(tools));
        let tools_ref = blob_ref_for_digest(&ContentDigest::sha256_of(&tools_bytes))?;
        record.insert(TOOLS_REF.to_owned(), Value::from(tools_ref.as_str()));

        let plan_bytes = canonical_json_bytes(&self.redact_json_value(plan_json));
        let plan_ref = blob_ref_for_digest(&ContentDigest::sha256_of(&plan_bytes))?;
        Ok(StoredPlan {
            plan_ref,
            blobs: vec![tools_bytes, plan_bytes],
        })
    }

    /// Rebuild the request plan that was frozen for the provider call `effect_id`, for example to
    /// inspect a call whose outcome a crash hid.
    ///
    /// Returns `None` if this session stored no plan for that call, as in databases from older
    /// versions. Fails if a part of the plan has been deleted or changed since.
    pub async fn load_submitted_plan(
        &self,
        effect_id: EffectId,
    ) -> Result<Option<ProviderRequestPlan>, RuntimeError> {
        let journal = self.store.load_journal(self.session_id).await?;
        let Some((plan_ref, expected_digest)) = journal.iter().find_map(|entry| {
            let payload = &entry.payload_json;
            let plan_ref = payload.get(REQUEST_PLAN_REF).and_then(Value::as_str)?;
            let digest = payload.get("plan_digest").and_then(Value::as_str)?;
            (entry.effect_id == Some(effect_id)).then_some((plan_ref, digest))
        }) else {
            return Ok(None);
        };

        let mut plan_json = self.load_plan_blob(plan_ref)?;
        let Some(record) = plan_json.as_object_mut() else {
            return Err(damaged_plan(effect_id));
        };
        let tools = match record.remove(TOOLS_REF) {
            Some(Value::String(tools_ref)) => self.load_plan_blob(&tools_ref)?,
            _ => return Err(damaged_plan(effect_id)),
        };
        record.insert("tools".to_owned(), tools);

        if let Some(Value::Array(messages)) = record.get_mut("messages") {
            for message in messages {
                if let Some(entry_id) = message.as_u64() {
                    let stored = self
                        .transcript_message(entry_id)
                        .ok_or_else(|| damaged_plan(effect_id))?;
                    *message = serde_json::to_value(project_message(stored))?;
                }
            }
        }

        let mut attachments = HashMap::with_capacity(self.replay_attachments.len());
        for attachment in &self.replay_attachments {
            let json = serde_json::to_value(attachment)?;
            attachments.insert(content_digest_from_json(&json).as_hex().to_owned(), json);
        }
        if let Some(Value::Array(digests)) = record.get_mut("replay_attachments") {
            for digest in digests {
                let found = digest.as_str().and_then(|hex| attachments.get(hex));
                *digest = found.ok_or_else(|| damaged_plan(effect_id))?.clone();
            }
        }

        let mut plan: ProviderRequestPlan = serde_json::from_value(plan_json)?;
        seal_plan(&mut plan)?;
        if plan.plan_digest.as_hex() != expected_digest {
            return Err(damaged_plan(effect_id));
        }
        Ok(Some(plan))
    }

    fn transcript_message(&self, entry_id: u64) -> Option<&CanonicalMessage> {
        let index = self
            .transcript
            .binary_search_by_key(&entry_id, |message| message.entry_id)
            .ok()?;
        self.transcript.get(index)
    }

    fn load_plan_blob(&self, blob_ref: &str) -> Result<Value, RuntimeError> {
        let bytes = self.store.load_blob_scoped(
            &BlobRef::new(blob_ref)?,
            &session_blob_scope(self.session_id),
        )?;
        Ok(serde_json::from_slice(&bytes)?)
    }
}

fn damaged_plan(effect_id: EffectId) -> RuntimeError {
    RuntimeError::Internal(format!(
        "the stored plan of provider call {} can no longer be rebuilt, because the session has changed since",
        effect_id.as_u64()
    ))
}
