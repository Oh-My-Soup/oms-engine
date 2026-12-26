//! Another session ID for a JSONL v4 document, for a database that has used the old one already.

use std::collections::HashMap;

use oms_contracts::{ContentDigest, ExecutionContextScope, IdempotencyKey, SessionId};
use oms_sdk::SdkError;
use serde_json::Value;

use super::v4_format::ParsedV4Document;
use crate::{
    schema::{context_blob_scope, session_blob_scope},
    store::copied_injection_id,
};

impl ParsedV4Document {
    /// Change the session ID to `new_id` in all records.
    ///
    /// Injection IDs and idempotency keys are unique in the whole database and are made from the
    /// session ID. They change too, or they could be those of the session that has the old ID.
    pub(super) fn reassign_session_id(&mut self, new_id: SessionId) -> Result<(), SdkError> {
        let header = &mut self.envelope.header;
        let old_id = std::mem::replace(&mut header.session_id, new_id);
        let old_context_scope = context_blob_scope(&header.context_scope);
        rescope(&mut header.context_scope, old_id, new_id);

        let blob_scopes = HashMap::from([
            (old_context_scope, context_blob_scope(&header.context_scope)),
            (session_blob_scope(old_id), session_blob_scope(new_id)),
        ]);
        for scope in self.blobs.iter_mut().flat_map(|blob| &mut blob.scopes) {
            rename(scope, &blob_scopes);
        }

        let injection_ids = self.reassign_receipts(old_id, new_id);
        self.reassign_journal(new_id, &injection_ids)?;
        self.reassign_retention_records(old_id, new_id)?;

        for metadata in &mut self.branch_metadata {
            metadata.session_id = new_id;
        }
        for label in &mut self.entry_labels {
            label.session_id = new_id;
        }
        for checkpoint in &mut self.checkpoints {
            checkpoint.session_id = new_id;
        }
        for boundary in &mut self.reset_boundaries {
            boundary.session_id = new_id;
        }
        Ok(())
    }

    /// Returns the new injection ID for each old one.
    fn reassign_receipts(
        &mut self,
        old_id: SessionId,
        new_id: SessionId,
    ) -> HashMap<String, String> {
        let stored = self
            .adopted_receipts
            .iter_mut()
            .map(|line| (line.branch_id, &mut line.receipt));
        let in_messages = self.transcript_entries.iter_mut().flat_map(|row| {
            let branch_id = row.branch_id;
            row.message
                .injection_receipts
                .iter_mut()
                .map(move |receipt| (branch_id, receipt))
        });

        let mut injection_ids: HashMap<String, String> = HashMap::new();
        for (branch_id, receipt) in stored.chain(in_messages) {
            let copied_id = injection_ids
                .entry(receipt.injection_id.clone())
                .or_insert_with(|| copied_injection_id(new_id, branch_id, receipt))
                .clone();
            receipt.injection_id = copied_id;
            rescope(&mut receipt.visibility_scope, old_id, new_id);
        }
        injection_ids
    }

    /// The journal names the contributions of each provider call by their injection IDs.
    fn reassign_journal(
        &mut self,
        new_id: SessionId,
        injection_ids: &HashMap<String, String>,
    ) -> Result<(), SdkError> {
        for line in &mut self.journal_entries {
            line.entry.session_id = new_id;
            if !rename_strings(&mut line.entry.payload_json, injection_ids) {
                continue;
            }
            let payload = serde_json::to_vec(&line.entry.payload_json).map_err(|error| {
                SdkError::Internal(format!("failed to serialize journal payload: {error}"))
            })?;
            line.entry.payload_digest = ContentDigest::sha256_of(&payload);
        }
        Ok(())
    }

    fn reassign_retention_records(
        &mut self,
        old_id: SessionId,
        new_id: SessionId,
    ) -> Result<(), SdkError> {
        let old_prefix = format!("ret:{}:", old_id.as_u64());
        for line in &mut self.retention_records {
            let old_key = line.record.idempotency_key.as_str();
            let new_key = match old_key.strip_prefix(&old_prefix) {
                Some(rest) => format!("ret:{}:{rest}", new_id.as_u64()),
                None => format!("{old_key}:session:{}", new_id.as_u64()),
            };
            line.record.idempotency_key = IdempotencyKey::new(new_key)?;
            line.record.session_id = new_id;
            if let Some(scope) = &mut line.scope {
                rescope(scope, old_id, new_id);
            }
        }
        Ok(())
    }
}

fn rescope(scope: &mut ExecutionContextScope, old_id: SessionId, new_id: SessionId) {
    if let ExecutionContextScope::Session { session_id, .. } = scope {
        if *session_id == old_id {
            *session_id = new_id;
        }
    }
}

/// Returns whether `text` was one of the old names.
fn rename(text: &mut String, new_names: &HashMap<String, String>) -> bool {
    let Some(new_name) = new_names.get(text) else {
        return false;
    };
    new_name.clone_into(text);
    true
}

/// Rename all strings in `value`. Returns whether one has changed.
fn rename_strings(value: &mut Value, new_names: &HashMap<String, String>) -> bool {
    let rename_all = |items: &mut dyn Iterator<Item = &mut Value>| {
        let mut has_changed = false;
        for item in items {
            has_changed |= rename_strings(item, new_names);
        }
        has_changed
    };
    match value {
        Value::String(text) => rename(text, new_names),
        Value::Array(items) => rename_all(&mut items.iter_mut()),
        Value::Object(fields) => rename_all(&mut fields.values_mut()),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}
