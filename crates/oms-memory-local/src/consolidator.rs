//! Two-phase rollout consolidation (`LocalMemoryConsolidator`).
//!
//! - **Phase 1**: Extracts bounded per-rollout summaries from unconsolidated retained exchanges
//!   into SQLite (`memory_rollouts`), applying secret redaction (`CS-55`) BEFORE truncation and
//!   verifying scope/session erasure tombstones inside the write transaction.
//! - **Phase 2**: Synthesizes active notes and Phase 1 rollout summaries via a pluggable
//!   [`MemorySummarizer`] (or [`DeterministicOfflineSummarizer`]), re-redacts all inputs and
//!   outputs (`CS-55`), and atomically writes per-scope `MEMORY.md` and `learned.md` inside a
//!   verified private (`0600`/`0700`) directory rejecting ancestor and leaf symlinks (`CS-48`/`CS-49`).

mod redaction;

use std::{
    fmt::Write as _,
    path::{Path, PathBuf},
    sync::Arc,
};

use async_trait::async_trait;
use oms_contracts::{BranchId, ContentDigest, ExecutionContextScope, SessionId};
use oms_sdk::SdkError;
use serde::{Deserialize, Serialize};

pub use self::redaction::{
    MAX_REDACTED_LITERALS, MEMORY_REDACTION_SENTINEL, MIN_REDACTED_KEY_BYTES, MemorySecretRedactor,
};
use crate::memory::{
    LocalMemorySystem, MemoryDiagnosticsReport, MemoryIndexRebuildReport, MemoryMaintenanceStats,
    MemoryNote, Phase2NoteIdentity, output_files, scope_key,
};

/// Canonical filename for consolidated long-term memory markdown.
pub const MEMORY_MD_FILENAME: &str = output_files::MEMORY_MD_FILENAME;

/// Canonical filename for consolidated distilled lessons markdown.
pub const LEARNED_MD_FILENAME: &str = output_files::LEARNED_MD_FILENAME;

/// Hard upper bound on Phase 1 rollouts processed per consolidation pass (`CS-37`).
pub const MAX_ROLLOUTS_PER_PASS: usize = 64;

/// Hard upper bound on total Phase 1 summaries supplied to Phase 2 (`CS-37`).
pub const MAX_PHASE2_ROLLOUT_INPUTS: usize = 256;

/// Hard upper bound on active notes supplied to Phase 2 (`CS-37`).
pub const MAX_PHASE2_ACTIVE_NOTES: usize = 512;

/// Maximum UTF-8 bytes extracted per rollout payload snippet (`CS-37`).
pub const MAX_ROLLOUT_SNIPPET_BYTES: usize = 4_096;

/// Maximum UTF-8 bytes permitted for generated `MEMORY.md` or `learned.md` (`CS-37`).
pub const MAX_CONSOLIDATED_MARKDOWN_BYTES: usize = 512 * 1024;

/// Phase 1 input supplied to [`MemorySummarizer::extract_rollout`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RolloutExtractionInput {
    pub scope: ExecutionContextScope,
    pub rollout_key: String,
    pub session_id: SessionId,
    pub branch_id: BranchId,
    pub exchange_entry_id: u64,
    pub payload_text: String,
}

/// Phase 1 output produced by [`MemorySummarizer::extract_rollout`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RolloutSummaryOutput {
    pub summary_text: String,
}

/// Phase 2 input supplied to [`MemorySummarizer::consolidate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsolidationInput {
    pub scope: ExecutionContextScope,
    pub active_notes: Vec<MemoryNote>,
    pub rollout_summaries: Vec<String>,
}

/// Phase 2 output produced by [`MemorySummarizer::consolidate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsolidationOutput {
    pub memory_md: String,
    pub learned_md: String,
}

/// Report returned by [`LocalMemoryConsolidator::consolidate_scope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsolidationReport {
    pub scope_key: String,
    pub phase1_processed: usize,
    pub phase2_updated: bool,
    pub memory_md_path: PathBuf,
    pub learned_md_path: PathBuf,
    pub memory_md_sha256: ContentDigest,
    pub learned_md_sha256: ContentDigest,
    pub redactions_applied: usize,
}

/// Pluggable 2-phase memory summarizer (LLM-backed or deterministic offline).
#[async_trait]
pub trait MemorySummarizer: Send + Sync {
    /// Phase 1: summarize a single retained rollout exchange into a compact durable note.
    async fn extract_rollout(
        &self,
        input: RolloutExtractionInput,
    ) -> Result<RolloutSummaryOutput, SdkError>;

    /// Phase 2: synthesize `MEMORY.md` and `learned.md` from active notes and Phase 1 summaries.
    async fn consolidate(&self, input: ConsolidationInput)
    -> Result<ConsolidationOutput, SdkError>;
}

/// Zero-network deterministic offline consolidator synthesizing clean Markdown summaries from
/// retained exchanges and active [`MemoryNote`]s.
#[derive(Debug, Default, Clone, Copy)]
pub struct DeterministicOfflineSummarizer;

#[async_trait]
impl MemorySummarizer for DeterministicOfflineSummarizer {
    async fn extract_rollout(
        &self,
        input: RolloutExtractionInput,
    ) -> Result<RolloutSummaryOutput, SdkError> {
        let condensed = collapse_whitespace_excerpt(&input.payload_text, 480);
        let summary_text = if condensed.is_empty() {
            format!(
                "Session {} branch {} entry {}: (empty exchange payload)",
                input.session_id.as_u64(),
                input.branch_id.as_u64(),
                input.exchange_entry_id
            )
        } else {
            format!(
                "Session {} branch {} entry {}: {condensed}",
                input.session_id.as_u64(),
                input.branch_id.as_u64(),
                input.exchange_entry_id
            )
        };
        Ok(RolloutSummaryOutput { summary_text })
    }

    async fn consolidate(
        &self,
        input: ConsolidationInput,
    ) -> Result<ConsolidationOutput, SdkError> {
        let skey = scope_key(&input.scope);

        let mut memory_md = format!("# Memory ({skey})\n\n");
        if input.active_notes.is_empty() {
            memory_md.push_str("_No pinned or active memory notes._\n");
        } else {
            memory_md.push_str("## Active Notes\n\n");
            for note in &input.active_notes {
                if writeln!(
                    memory_md,
                    "- **{}** (priority {}): {}",
                    note.key,
                    note.priority,
                    collapse_whitespace_excerpt(&note.content, 512)
                )
                .is_err()
                {
                    return Err(SdkError::Internal(
                        "failed to format memory note line".to_owned(),
                    ));
                }
            }
        }
        if !input.rollout_summaries.is_empty() {
            memory_md.push_str("\n## Consolidated Rollouts\n\n");
            for summary in &input.rollout_summaries {
                memory_md.push_str("- ");
                memory_md.push_str(summary.trim());
                memory_md.push('\n');
            }
        }

        let mut learned_md = format!("# Learned Patterns ({skey})\n\n");
        let mut lessons = Vec::new();
        for note in &input.active_notes {
            let line = format!(
                "{}: {}",
                note.key,
                collapse_whitespace_excerpt(&note.content, 240)
            );
            if !lessons.contains(&line) {
                lessons.push(line);
            }
        }
        for summary in &input.rollout_summaries {
            let trimmed = summary.trim().to_owned();
            if !trimmed.is_empty() && !lessons.contains(&trimmed) {
                lessons.push(trimmed);
            }
        }
        if lessons.is_empty() {
            learned_md.push_str("_No distilled lessons recorded yet._\n");
        } else {
            for lesson in lessons {
                learned_md.push_str("- ");
                learned_md.push_str(&lesson);
                learned_md.push('\n');
            }
        }

        Ok(ConsolidationOutput {
            memory_md,
            learned_md,
        })
    }
}

/// Two-phase rollout consolidator writing atomic, per-scope redacted `MEMORY.md` and `learned.md`
/// files under a confined private directory, with integrated database maintenance diagnostics.
#[derive(Clone)]
pub struct LocalMemoryConsolidator {
    memory: LocalMemorySystem,
    output_dir: PathBuf,
    summarizer: Arc<dyn MemorySummarizer>,
    redactor: MemorySecretRedactor,
}

impl std::fmt::Debug for LocalMemoryConsolidator {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LocalMemoryConsolidator")
            .field("output_dir", &self.output_dir)
            .finish_non_exhaustive()
    }
}

impl LocalMemoryConsolidator {
    /// Construct a consolidator using a pluggable [`MemorySummarizer`].
    ///
    /// Automatically registers `output_dir` on `memory` (best-effort if the directory does not
    /// exist yet) so scope deletions also clean up `MEMORY.md` and `learned.md` on disk.
    pub fn new(
        memory: LocalMemorySystem,
        output_dir: impl Into<PathBuf>,
        summarizer: Arc<dyn MemorySummarizer>,
    ) -> Self {
        let output_dir = output_dir.into();
        if std::fs::symlink_metadata(&output_dir).is_ok() {
            drop(memory.with_memory_output_dir(&output_dir));
        }
        Self {
            memory,
            output_dir,
            summarizer,
            redactor: MemorySecretRedactor::default(),
        }
    }

    /// Construct a deterministic offline consolidator backed by [`DeterministicOfflineSummarizer`].
    pub fn offline(memory: LocalMemorySystem, output_dir: impl Into<PathBuf>) -> Self {
        Self::new(memory, output_dir, Arc::new(DeterministicOfflineSummarizer))
    }

    /// Register additional literal secrets (e.g. session API keys) to redact prior to writing
    /// `MEMORY.md` / `learned.md` (`CS-55`).
    pub fn with_extra_redacted_literals(mut self, literals: Vec<String>) -> Self {
        self.redactor = MemorySecretRedactor::new(literals);
        self
    }

    /// Borrow the underlying [`LocalMemorySystem`].
    pub const fn memory(&self) -> &LocalMemorySystem {
        &self.memory
    }

    /// Borrow the root confined memory markdown output directory.
    pub fn memory_dir(&self) -> &Path {
        &self.output_dir
    }

    /// Return the isolated per-scope output directory under [`Self::memory_dir`] so different
    /// scopes can never overwrite each other's `MEMORY.md` / `learned.md`.
    pub fn scope_output_dir(&self, scope: &ExecutionContextScope) -> PathBuf {
        self.output_dir
            .join(output_files::scope_output_subdir(scope))
    }

    /// Path of the consolidated `MEMORY.md` file for `scope`.
    pub fn memory_md_path(&self, scope: &ExecutionContextScope) -> PathBuf {
        self.scope_output_dir(scope).join(MEMORY_MD_FILENAME)
    }

    /// Path of the consolidated `learned.md` file for `scope`.
    pub fn learned_md_path(&self, scope: &ExecutionContextScope) -> PathBuf {
        self.scope_output_dir(scope).join(LEARNED_MD_FILENAME)
    }

    /// Delete `scope` in the underlying [`LocalMemorySystem`], ensure its `MEMORY.md` and
    /// `learned.md` are removed on disk, and immediately re-consolidate every non-deleted affected
    /// parent scope (such as the owning `Project` scope when one of its sessions is deleted) so
    /// deleted session text is purged from parent markdown while surviving sessions remain.
    pub async fn delete_scope(
        &self,
        scope: &ExecutionContextScope,
    ) -> Result<Vec<ConsolidationReport>, SdkError> {
        let outcome = self.memory.delete_scope_with_outcome(scope).await?;
        output_files::remove_scope_markdown_files_in_dir(
            &self.output_dir,
            &output_files::scope_output_subdir(scope),
        )?;

        let mut reports = Vec::new();
        for parent_scope in outcome.affected_parent_scopes {
            if self.memory.is_scope_deleted(&parent_scope)? {
                continue;
            }
            let report = self.consolidate_scope(&parent_scope).await?;
            reports.push(report);
        }
        Ok(reports)
    }

    /// Execute 2-phase rollout consolidation for `scope`, atomically writing redacted per-scope
    /// `MEMORY.md` and `learned.md` inside the confined output directory (`CS-55`, `CS-37`).
    pub async fn consolidate_scope(
        &self,
        scope: &ExecutionContextScope,
    ) -> Result<ConsolidationReport, SdkError> {
        output_files::ensure_confined_memory_dir(&self.output_dir)?;
        let scope_dir = self.scope_output_dir(scope);
        output_files::ensure_confined_memory_dir(&scope_dir)?;

        if self.memory.is_scope_deleted(scope)? {
            return Err(SdkError::MemoryDeleted(format!(
                "cannot consolidate deleted memory scope `{}`",
                scope_key(scope)
            )));
        }

        let mut total_redactions = 0usize;

        // Phase 1: Extract bounded unconsolidated retained exchanges for `scope`.
        let pending = self
            .memory
            .load_pending_rollout_exchanges(scope, MAX_ROLLOUTS_PER_PASS)?;
        let mut phase1_processed = 0usize;
        for exchange in pending {
            let raw_text = String::from_utf8_lossy(&exchange.payload);
            // Redact BEFORE truncating so a secret straddling the 4 KiB boundary cannot leak!
            let (scrubbed_full, input_hits) = self.redactor.redact(&raw_text);
            let scrubbed_input = truncate_utf8(&scrubbed_full, MAX_ROLLOUT_SNIPPET_BYTES);
            total_redactions = total_redactions.saturating_add(input_hits);

            let extracted = self
                .summarizer
                .extract_rollout(RolloutExtractionInput {
                    scope: scope.clone(),
                    rollout_key: exchange.idempotency_key.clone(),
                    session_id: exchange.session_id,
                    branch_id: exchange.branch_id,
                    exchange_entry_id: exchange.exchange_entry_id,
                    payload_text: scrubbed_input,
                })
                .await?;
            let (scrubbed_summary, out_hits) = self.redactor.redact(&extracted.summary_text);
            total_redactions = total_redactions.saturating_add(out_hits);

            let inserted = self.memory.record_phase1_rollout(
                scope,
                &exchange.idempotency_key,
                exchange.session_id,
                exchange.branch_id,
                exchange.source_created_at_ms,
                &truncate_utf8(&scrubbed_summary, MAX_ROLLOUT_SNIPPET_BYTES),
            )?;
            if inserted {
                phase1_processed = phase1_processed.saturating_add(1);
            }
        }

        // Phase 2: Snapshot active notes, Phase 1 rollout summaries, and target erasure state in
        // a single read transaction before async summarization so any concurrent erasure, note
        // deletion, or note modification is detected before writing per-scope markdown.
        let snapshot = self.memory.load_phase2_snapshot(
            scope,
            MAX_PHASE2_ACTIVE_NOTES,
            MAX_PHASE2_ROLLOUT_INPUTS,
        )?;
        let note_identities: Vec<Phase2NoteIdentity> = snapshot
            .active_notes
            .iter()
            .map(|note| Phase2NoteIdentity {
                key: note.key.clone(),
                content_digest: note.content_digest.clone(),
            })
            .collect();
        let unconsolidated_keys: Vec<String> = snapshot
            .stored_rollouts
            .iter()
            .filter(|row| !row.consolidated)
            .map(|row| row.rollout_key.clone())
            .collect();

        // Redact BOTH `note.key` AND `note.content`, and re-redact ALL `rollout_summaries`,
        // BEFORE passing anything to a pluggable/outbound `MemorySummarizer` (`CS-55`).
        let sanitized_notes: Vec<MemoryNote> = snapshot
            .active_notes
            .into_iter()
            .map(|mut note| {
                let (clean_key, key_hits) = self.redactor.redact(&note.key);
                let (clean_content, content_hits) = self.redactor.redact(&note.content);
                total_redactions = total_redactions
                    .saturating_add(key_hits)
                    .saturating_add(content_hits);
                note.key = clean_key;
                note.content = clean_content;
                note
            })
            .collect();
        let rollout_summaries: Vec<String> = snapshot
            .stored_rollouts
            .iter()
            .map(|row| {
                let (clean_summary, summary_hits) = self.redactor.redact(&row.summary_text);
                total_redactions = total_redactions.saturating_add(summary_hits);
                clean_summary
            })
            .collect();

        let consolidated = self
            .summarizer
            .consolidate(ConsolidationInput {
                scope: scope.clone(),
                active_notes: sanitized_notes,
                rollout_summaries,
            })
            .await?;

        // Re-check target scope (both `deleted_scopes` and `scope_erasures`), every snapshotted
        // active note, and every contributing rollout / Session scope right before writing files
        // on disk so a concurrent erasure or deletion during async summarization can never
        // resurrect deleted content into `MEMORY.md` / `learned.md`.
        self.memory.verify_phase2_inputs_valid(
            scope,
            snapshot.target_erasure_state,
            &note_identities,
            &snapshot.stored_rollouts,
        )?;

        let (redacted_memory_md, mem_hits) = self.redactor.redact(&consolidated.memory_md);
        let (redacted_learned_md, learned_hits) = self.redactor.redact(&consolidated.learned_md);
        total_redactions = total_redactions
            .saturating_add(mem_hits)
            .saturating_add(learned_hits);

        let bounded_memory_md = truncate_utf8(&redacted_memory_md, MAX_CONSOLIDATED_MARKDOWN_BYTES);
        let bounded_learned_md =
            truncate_utf8(&redacted_learned_md, MAX_CONSOLIDATED_MARKDOWN_BYTES);

        // Re-verify confined dirs and record `output_dir` durably BEFORE writing markdown so
        // scope deletion always discovers and cleans up written files even after a crash.
        output_files::ensure_confined_memory_dir(&self.output_dir)?;
        output_files::ensure_confined_memory_dir(&scope_dir)?;
        self.memory
            .record_consolidated_output_dir(scope, &self.output_dir)?;

        let memory_md_path = self.memory_md_path(scope);
        let learned_md_path = self.learned_md_path(scope);
        output_files::write_confined_markdown(&memory_md_path, bounded_memory_md.as_bytes())?;
        output_files::write_confined_markdown(&learned_md_path, bounded_learned_md.as_bytes())?;

        self.memory
            .mark_rollouts_consolidated(&unconsolidated_keys)?;

        let memory_md_sha256 = ContentDigest::sha256_of(bounded_memory_md.as_bytes());
        let learned_md_sha256 = ContentDigest::sha256_of(bounded_learned_md.as_bytes());

        Ok(ConsolidationReport {
            scope_key: scope_key(scope),
            phase1_processed,
            phase2_updated: true,
            memory_md_path,
            learned_md_path,
            memory_md_sha256,
            learned_md_sha256,
            redactions_applied: total_redactions,
        })
    }

    /// Return storage, queue, and index maintenance statistics.
    pub fn stats(&self) -> Result<MemoryMaintenanceStats, SdkError> {
        self.memory.stats()
    }

    /// Run integrity, digest, orphan, and index diagnostics.
    pub fn diagnose(&self) -> Result<MemoryDiagnosticsReport, SdkError> {
        self.memory.diagnose()
    }

    /// Return the total count of pending Phase 1 + Phase 2 consolidation work items.
    pub fn queue_len(&self) -> Result<usize, SdkError> {
        self.memory.queue_len()
    }

    /// Rebuild the deterministic keyword index and prune any orphaned blobs.
    pub fn rebuild_index(&self) -> Result<MemoryIndexRebuildReport, SdkError> {
        self.memory.rebuild_index()
    }
}

fn collapse_whitespace_excerpt(raw: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for part in raw.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        if out.len().saturating_add(part.len()) > max_bytes {
            let remaining = max_bytes.saturating_sub(out.len());
            if remaining > 0 {
                out.push_str(&truncate_utf8(part, remaining));
            }
            break;
        }
        out.push_str(part);
    }
    out
}

fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let cut = input.floor_char_boundary(max_bytes);
    input.get(..cut).unwrap_or_default().to_owned()
}
