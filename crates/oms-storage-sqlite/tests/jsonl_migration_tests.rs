//! Comprehensive tests for Phase 2 JSONL v3 Importer & JSONL v4 Interchange Exporter/Importer
//! (RFC-0001 v5 §4.4 Slot 4, §7 Phase 2, §8.2).

#![allow(clippy::expect_used, reason = "test code")]

use oms_contracts::{
    ArtifactDigest, BranchId, CanonicalMessage, ContentBlock, ContentDigest, DeliveryState,
    EffectId, EffectLifecycleState, EngineId, ExecutionContextScope, ExecutionOwner,
    IdempotencyKey, InjectionReceipt, JournalEntry, LeaseEpoch, LogicalCallId, MessageRole,
    ModuleId, PromptRegion, ProviderCallId, RetentionRecord, RetentionStatus, SessionHeader,
    SessionId, StorageFence, ToolCallSpec, ToolOutcome, ToolOutput, ToolResultBlock, TurnId,
};
use oms_sdk::{SdkError, SessionStore};
use oms_storage_sqlite::{
    JSONL_V3_TITLE_SLOT_BYTES, JSONL_V4_HEADER_TYPE, JSONL_V4_SCHEMA_VERSION, SqliteSessionStore,
    blob_ref_for_digest, format_v3_title_slot, session_blob_scope,
};
use semver::Version;
use serde_json::{Value, json};

fn assert_store_completely_empty_for_session(store: &SqliteSessionStore, sid: SessionId) {
    assert!(matches!(store.get_title(sid), Err(SdkError::NotFound(_))));
    assert!(matches!(store.move_state(sid), Err(SdkError::NotFound(_))));
    assert!(matches!(
        store.load_transcript_arena(sid),
        Err(SdkError::NotFound(_))
    ));
    assert!(matches!(
        store.export_jsonl_v4(sid),
        Err(SdkError::NotFound(_))
    ));
    assert_eq!(
        store.load_all_retention(sid).expect("query retention"),
        Vec::new()
    );
    assert_eq!(
        store
            .load_adopted_receipts(sid, BranchId::initial())
            .expect("query receipts"),
        Vec::new()
    );
}

/// Test 1:
/// Import realistic `oh-my-soup` JSONL v3 transcript containing:
/// - 256-byte padded line-1 `title` slot (plus later `title_change` override, and direct slot check),
/// - multi-turn `user` / `assistant` (thinking + parallel `toolCall`s) / out-of-order `toolResult`s,
/// - abandoned fork branch + off-branch `model_usage` and `custom` entries carrying `activeLeafId`,
/// - `reset_boundary` (eliding pre-reset history) and readable `compaction` summary + `firstKeptEntryId`
///   (plus an unreadable provider-mismatched remote compaction ignored in favor of the readable compaction),
/// verifying exact active branch projection, resolved title, 1:1 canonical call/result pairing, and
/// SQLite arena `parent_seq < seq` invariant!
#[tokio::test]
async fn test_1_import_realistic_oh_my_soup_jsonl_v3_transcript() {
    let store = SqliteSessionStore::open_in_memory().expect("open in-memory store");
    let target_sid = SessionId::new(101);
    let writer = EngineId::new(7);
    let epoch = LeaseEpoch::new(1);

    let title_slot = format_v3_title_slot(
        "Initial Auto Title",
        Some("auto"),
        "2026-12-18T09:00:00.000Z",
    )
    .expect("format 256-byte v3 title slot");
    assert_eq!(title_slot.len(), JSONL_V3_TITLE_SLOT_BYTES);
    assert!(title_slot.ends_with('\n'));

    let lines = vec![
        json!({
            "type": "session",
            "version": 3,
            "id": "8f1d4e2a-9c3b-4d7e-8a12-556677889900",
            "cwd": "/home/oms/project",
            "timestamp": "2026-12-18T09:00:00.000Z",
            "parentSession": "11111111-2222-3333-4444-555555555555"
        }),
        // Pre-reset conversation turns that MUST be elided by `rb-1`.
        json!({
            "type": "message",
            "id": "pre-u1",
            "parentId": null,
            "timestamp": "2026-12-18T09:01:00.000Z",
            "message": {
                "role": "user",
                "content": "Old scratch turn before /clear",
                "timestamp": 1_766_048_460_000u64
            }
        }),
        json!({
            "type": "message",
            "id": "pre-a1",
            "parentId": "pre-u1",
            "timestamp": "2026-12-18T09:01:05.000Z",
            "message": {
                "role": "assistant",
                "provider": "anthropic",
                "model": "claude-sonnet-4-5",
                "stopReason": "end_turn",
                "content": [{ "type": "text", "text": "Old scratch reply" }],
                "timestamp": 1_766_048_465_000u64
            }
        }),
        // `/clear` durable reset boundary!
        json!({
            "type": "reset_boundary",
            "id": "rb-1",
            "parentId": "pre-a1",
            "timestamp": "2026-12-18T09:02:00.000Z"
        }),
        // Model & thinking settings on the active post-reset branch.
        json!({
            "type": "model_change",
            "id": "mc-1",
            "parentId": "rb-1",
            "timestamp": "2026-12-18T09:02:01.000Z",
            "model": "anthropic/claude-opus-4-6",
            "role": "default"
        }),
        json!({
            "type": "thinking_level_change",
            "id": "tl-1",
            "parentId": "mc-1",
            "timestamp": "2026-12-18T09:02:02.000Z",
            "thinkingLevel": "high",
            "configured": "high"
        }),
        // Early post-reset turns that will be summarized by compaction `comp-1` (before `firstKeptEntryId`).
        json!({
            "type": "message",
            "id": "early-u1",
            "parentId": "tl-1",
            "timestamp": "2026-12-18T09:03:00.000Z",
            "message": {
                "role": "user",
                "content": "Survey the SQLite WAL schema first.",
                "timestamp": 1_766_048_580_000u64
            }
        }),
        json!({
            "type": "message",
            "id": "early-a1",
            "parentId": "early-u1",
            "timestamp": "2026-12-18T09:03:10.000Z",
            "message": {
                "role": "assistant",
                "provider": "anthropic",
                "model": "claude-opus-4-6",
                "stopReason": "end_turn",
                "content": [{ "type": "text", "text": "Surveyed 6 SQLite tables." }],
                "timestamp": 1_766_048_590_000u64
            }
        }),
        // First kept turn (`firstKeptEntryId = "kept-u2"`): multi-turn with parallel toolCalls & out-of-order toolResults!
        json!({
            "type": "message",
            "id": "kept-u2",
            "parentId": "early-a1",
            "timestamp": "2026-12-18T09:05:00.000Z",
            "message": {
                "role": "user",
                "content": [{ "type": "text", "text": "Read schema.rs and store.rs in parallel." }],
                "timestamp": 1_766_048_700_000u64
            }
        }),
        json!({
            "type": "message",
            "id": "kept-a2",
            "parentId": "kept-u2",
            "timestamp": "2026-12-18T09:05:05.000Z",
            "message": {
                "role": "assistant",
                "provider": "anthropic",
                "model": "claude-opus-4-6",
                "stopReason": "tool_use",
                "content": [
                    {
                        "type": "thinking",
                        "thinking": "I should inspect both files concurrently.",
                        "thinkingSignature": "sig_opus_001"
                    },
                    {
                        "type": "toolCall",
                        "id": "toolu_read_schema",
                        "name": "read_file",
                        "arguments": { "path": "src/schema.rs" }
                    },
                    {
                        "type": "toolCall",
                        "id": "toolu_read_store",
                        "name": "read_file",
                        "arguments": { "path": "src/store.rs" }
                    }
                ],
                "timestamp": 1_766_048_705_000u64
            }
        }),
        // Out-of-order toolResult arrival: `toolu_read_store` completes BEFORE `toolu_read_schema`!
        json!({
            "type": "message",
            "id": "kept-tr-store",
            "parentId": "kept-a2",
            "timestamp": "2026-12-18T09:05:06.000Z",
            "message": {
                "role": "toolResult",
                "toolCallId": "toolu_read_store",
                "toolName": "read_file",
                "content": [{ "type": "text", "text": "pub struct SqliteSessionStore { ... }" }],
                "details": { "lines": 2007 },
                "isError": false,
                "timestamp": 1_766_048_706_000u64
            }
        }),
        json!({
            "type": "message",
            "id": "kept-tr-schema",
            "parentId": "kept-tr-store",
            "timestamp": "2026-12-18T09:05:07.000Z",
            "message": {
                "role": "toolResult",
                "toolCallId": "toolu_read_schema",
                "toolName": "read_file",
                "content": [{ "type": "text", "text": "CREATE TABLE IF NOT EXISTS sessions ..." }],
                "details": { "lines": 342 },
                "isError": false,
                "timestamp": 1_766_048_707_000u64
            }
        }),
        // Abandoned forked side-branch off `kept-u2` that MUST NOT appear in the active branch projection!
        json!({
            "type": "message",
            "id": "abandoned-branch-a",
            "parentId": "kept-u2",
            "timestamp": "2026-12-18T09:05:08.000Z",
            "message": {
                "role": "assistant",
                "provider": "anthropic",
                "model": "claude-opus-4-6",
                "stopReason": "end_turn",
                "content": [{ "type": "text", "text": "DEAD BRANCH SHOULD NOT BE IMPORTED" }],
                "timestamp": 1_766_048_708_000u64
            }
        }),
        // Readable compaction summarizing `early-u1..early-a1`, keeping from `kept-u2` onward.
        json!({
            "type": "compaction",
            "id": "comp-1",
            "parentId": "kept-tr-schema",
            "timestamp": "2026-12-18T09:06:00.000Z",
            "summary": "Compacted Summary: Reviewed all 6 SQLite WAL tables and fencing invariants.",
            "firstKeptEntryId": "kept-u2",
            "tokensBefore": 18400,
            "tokensAfter": 3200
        }),
        // Later unreadable OpenAI-bound remote compaction with empty summary (must fall back to `comp-1`!).
        json!({
            "type": "compaction",
            "id": "comp-unreadable",
            "parentId": "comp-1",
            "timestamp": "2026-12-18T09:06:05.000Z",
            "summary": "   ",
            "firstKeptEntryId": "kept-u2",
            "tokensBefore": 4000,
            "preserveData": {
                "openaiRemoteCompaction": {
                    "provider": "openai",
                    "replacementHistory": []
                }
            }
        }),
        // Post-compaction assistant completion & second user turn on active branch.
        json!({
            "type": "message",
            "id": "post-a2-final",
            "parentId": "comp-unreadable",
            "timestamp": "2026-12-18T09:06:10.000Z",
            "message": {
                "role": "assistant",
                "provider": "anthropic",
                "model": "claude-opus-4-6",
                "stopReason": "end_turn",
                "content": [{ "type": "text", "text": "Both schema.rs and store.rs are clean." }],
                "timestamp": 1_766_048_770_000u64
            }
        }),
        json!({
            "type": "message",
            "id": "post-u3",
            "parentId": "post-a2-final",
            "timestamp": "2026-12-18T09:07:00.000Z",
            "message": {
                "role": "user",
                "content": "Ship Phase 2 JSONL migration.",
                "timestamp": 1_766_048_820_000u64
            }
        }),
        json!({
            "type": "message",
            "id": "active-leaf-a3",
            "parentId": "post-u3",
            "timestamp": "2026-12-18T09:07:12.000Z",
            "message": {
                "role": "assistant",
                "provider": "anthropic",
                "model": "claude-opus-4-6",
                "stopReason": "end_turn",
                "content": [{ "type": "text", "text": "JSONL v3 importer & v4 exporter ready." }],
                "timestamp": 1_766_048_832_000u64
            }
        }),
        // User rename via `title_change` overriding line-1 slot title while preserving active leaf.
        json!({
            "type": "title_change",
            "id": "tc-1",
            "parentId": "active-leaf-a3",
            "activeLeafId": "active-leaf-a3",
            "timestamp": "2026-12-18T09:07:15.000Z",
            "title": "Phase 2 JSONL v3/v4 Migration",
            "previousTitle": "Initial Auto Title",
            "source": "user"
        }),
        // Trailing off-branch bookkeeping entries (`custom` + `model_usage`) whose `parentId` points
        // to the abandoned branch, carrying `activeLeafId: "active-leaf-a3"` so they DO NOT hijack the leaf!
        json!({
            "type": "custom",
            "id": "custom-bookkeeping-1",
            "parentId": "abandoned-branch-a",
            "activeLeafId": "active-leaf-a3",
            "timestamp": "2026-12-18T09:07:20.000Z",
            "customType": "committed-head",
            "data": { "hash": "abc123" }
        }),
        json!({
            "type": "model_usage",
            "id": "usage-side-channel-1",
            "parentId": "abandoned-branch-a",
            "activeLeafId": "active-leaf-a3",
            "timestamp": "2026-12-18T09:07:25.000Z",
            "purpose": "title_generation",
            "api": "anthropic-messages",
            "provider": "anthropic",
            "model": "claude-haiku-4-5",
            "stopReason": "end_turn",
            "usage": { "input": 120, "output": 12 }
        }),
    ];

    let mut jsonl_v3 = title_slot;
    for item in &lines {
        jsonl_v3.push_str(&serde_json::to_string(item).expect("serialize v3 line"));
        jsonl_v3.push('\n');
    }

    let report = store
        .import_jsonl_v3(&jsonl_v3, target_sid, writer, epoch)
        .expect("import realistic JSONL v3 transcript");

    assert!(report.had_title_slot);
    assert_eq!(
        report.legacy_session_id,
        "8f1d4e2a-9c3b-4d7e-8a12-555677889900".replace("5556", "5566")
    );
    assert_eq!(report.legacy_cwd, "/home/oms/project");
    assert_eq!(
        report.legacy_parent_session.as_deref(),
        Some("11111111-2222-3333-4444-555555555555")
    );
    assert_eq!(
        report.title.as_deref(),
        Some("Phase 2 JSONL v3/v4 Migration")
    );
    assert_eq!(
        store.get_title(target_sid).expect("get_title").as_deref(),
        Some("Phase 2 JSONL v3/v4 Migration")
    );
    assert_eq!(report.active_leaf_id.as_deref(), Some("active-leaf-a3"));
    assert_eq!(report.applied_reset_boundary_id.as_deref(), Some("rb-1"));
    assert_eq!(report.applied_compaction_id.as_deref(), Some("comp-1"));
    assert_eq!(
        report.active_model.as_deref(),
        Some("anthropic/claude-opus-4-6")
    );
    assert_eq!(report.thinking_level.as_deref(), Some("high"));
    assert_eq!(report.paired_tool_call_count, 2);
    assert_eq!(report.imported_message_count, 7);

    // Verify exact active-branch canonical transcript projection:
    // 1. Developer: compaction summary (`comp-1`)
    // 2. User: `kept-u2` ("Read schema.rs and store.rs in parallel.")
    // 3. Assistant: `kept-a2` (Reasoning + ToolCall(schema) + ToolCall(store))
    // 4. Tool: paired ToolResults REORDERED into canonical call order (schema FIRST, store SECOND!)
    // 5. Assistant: `post-a2-final`
    // 6. User: `post-u3`
    // 7. Assistant: `active-leaf-a3`
    let transcript = store
        .load_transcript(target_sid, BranchId::initial())
        .await
        .expect("load imported transcript");
    assert_eq!(transcript.len(), 7);

    assert_eq!(transcript[0].role, MessageRole::Developer);
    assert_eq!(
        transcript[0].content,
        vec![ContentBlock::Text {
            text: "Compacted Summary: Reviewed all 6 SQLite WAL tables and fencing invariants."
                .to_owned()
        }]
    );

    assert_eq!(transcript[1].role, MessageRole::User);
    assert_eq!(
        transcript[1].content,
        vec![ContentBlock::Text {
            text: "Read schema.rs and store.rs in parallel.".to_owned()
        }]
    );

    assert_eq!(transcript[2].role, MessageRole::Assistant);
    assert_eq!(transcript[2].content.len(), 3);
    assert_eq!(
        transcript[2].content[0],
        ContentBlock::Reasoning {
            text: "I should inspect both files concurrently.".to_owned(),
            signature: Some("sig_opus_001".to_owned()),
        }
    );

    let (call1, call2) = match (&transcript[2].content[1], &transcript[2].content[2]) {
        (ContentBlock::ToolCall(c1), ContentBlock::ToolCall(c2)) => (c1, c2),
        other => panic!("expected two ToolCall blocks, got {other:?}"),
    };
    assert_eq!(call1.logical_call_id, LogicalCallId::new(1));
    assert_eq!(
        call1.provider_call_id.as_ref().map(ProviderCallId::as_str),
        Some("toolu_read_schema")
    );
    assert_eq!(call2.logical_call_id, LogicalCallId::new(2));
    assert_eq!(
        call2.provider_call_id.as_ref().map(ProviderCallId::as_str),
        Some("toolu_read_store")
    );

    // Tool results MUST appear in canonical call order (LogicalCallId 1 = schema, LogicalCallId 2 = store),
    // even though `kept-tr-store` arrived before `kept-tr-schema` in the v3 JSONL file!
    assert_eq!(transcript[3].role, MessageRole::Tool);
    assert_eq!(transcript[3].content.len(), 2);
    let (res1, res2) = match (&transcript[3].content[0], &transcript[3].content[1]) {
        (ContentBlock::ToolResult(r1), ContentBlock::ToolResult(r2)) => (r1, r2),
        other => panic!("expected two ToolResult blocks, got {other:?}"),
    };
    assert_eq!(res1.logical_call_id, LogicalCallId::new(1));
    assert_eq!(
        res1.provider_call_id.as_ref().map(ProviderCallId::as_str),
        Some("toolu_read_schema")
    );
    assert_eq!(res2.logical_call_id, LogicalCallId::new(2));
    assert_eq!(
        res2.provider_call_id.as_ref().map(ProviderCallId::as_str),
        Some("toolu_read_store")
    );

    assert_eq!(transcript[4].role, MessageRole::Assistant);
    assert_eq!(transcript[5].role, MessageRole::User);
    assert_eq!(transcript[6].role, MessageRole::Assistant);
    assert_eq!(
        transcript[6].content,
        vec![ContentBlock::Text {
            text: "JSONL v3 importer & v4 exporter ready.".to_owned()
        }]
    );

    // Ensure pre-reset, compacted-away, and abandoned-branch text NEVER leaked into canonical transcript!
    let full_dump = serde_json::to_string(&transcript).expect("serialize transcript");
    assert!(!full_dump.contains("Old scratch"));
    assert!(!full_dump.contains("Surveyed 6 SQLite tables"));
    assert!(!full_dump.contains("DEAD BRANCH SHOULD NOT BE IMPORTED"));

    // Verify physical SQLite arena `parent_seq < seq` and `parent_entry_id < entry_id` invariants!
    let arena = store
        .load_transcript_arena(target_sid)
        .expect("load transcript arena");
    assert_eq!(arena.len(), 7);
    assert_eq!(arena[0].parent_seq, None);
    assert_eq!(arena[0].parent_entry_id, None);
    for window in arena.windows(2) {
        let prev = &window[0];
        let curr = &window[1];
        assert_eq!(curr.parent_seq, Some(prev.seq));
        assert!(
            curr.parent_seq.expect("has parent_seq") < curr.seq,
            "arena parent_seq < seq violated: {:?} >= {}",
            curr.parent_seq,
            curr.seq
        );
        assert_eq!(curr.parent_entry_id, Some(prev.entry_id));
        assert!(curr.parent_entry_id.expect("has parent_entry_id") < curr.entry_id);
    }

    // Also verify a later `reset_boundary` AFTER a `compaction` cleanly elides the earlier compaction,
    // and that a 256-byte line-1 `title` slot without `title_change` sets the title directly!
    let sid_post_reset = SessionId::new(102);
    let slot_only = format_v3_title_slot(
        "Slot Title Without Override",
        Some("user"),
        "2026-12-18T10:00:00.000Z",
    )
    .expect("256-byte slot");
    assert_eq!(slot_only.len(), JSONL_V3_TITLE_SLOT_BYTES);
    let post_reset_v3 = format!(
        "{slot_only}{}\n{}\n{}\n{}\n{}\n",
        json!({"type":"session","version":3,"id":"sess-2","cwd":"/tmp","timestamp":"2026-12-18T10:00:00.000Z"}),
        json!({"type":"message","id":"m1","parentId":null,"timestamp":"2026-12-18T10:00:01.000Z","message":{"role":"user","content":"before compaction"}}),
        json!({"type":"compaction","id":"c-old","parentId":"m1","timestamp":"2026-12-18T10:00:02.000Z","summary":"Old summary before /clear","firstKeptEntryId":"m1"}),
        json!({"type":"reset_boundary","id":"rb-after","parentId":"c-old","timestamp":"2026-12-18T10:00:03.000Z"}),
        json!({"type":"message","id":"m2","parentId":"rb-after","timestamp":"2026-12-18T10:00:04.000Z","message":{"role":"user","content":"fresh post-reset prompt"}}),
    );
    let post_reset_report = store
        .import_jsonl_v3(&post_reset_v3, sid_post_reset, writer, epoch)
        .expect("import post-reset v3");
    assert_eq!(
        post_reset_report.title.as_deref(),
        Some("Slot Title Without Override")
    );
    assert_eq!(
        post_reset_report.applied_reset_boundary_id.as_deref(),
        Some("rb-after")
    );
    assert_eq!(post_reset_report.applied_compaction_id, None);
    let tr2 = store
        .load_transcript(sid_post_reset, BranchId::initial())
        .await
        .expect("load tr2");
    assert_eq!(tr2.len(), 1);
    assert_eq!(
        tr2[0].content,
        vec![ContentBlock::Text {
            text: "fresh post-reset prompt".to_owned()
        }]
    );
}

/// Test 2:
/// Cyclic `parentId` (`A -> B -> A`), wrong version (`version: 99`), and malformed JSON lines
/// MUST be rejected cleanly with zero partial DB rows!
#[tokio::test]
async fn test_2_rejects_cyclic_parent_id_wrong_version_and_malformed_jsonl_atomically() {
    let store = SqliteSessionStore::open_in_memory().expect("open in-memory store");
    let writer = EngineId::new(1);
    let epoch = LeaseEpoch::new(1);

    // 2a. Cyclic `parentId` graph (`A -> B -> A`).
    let sid_cycle = SessionId::new(201);
    let cyclic_v3 = format!(
        "{}\n{}\n{}\n",
        json!({"type":"session","version":3,"id":"cyclic-sess","cwd":"/home/oms","timestamp":"2026-12-18T10:00:00.000Z"}),
        json!({"type":"message","id":"A","parentId":"B","timestamp":"2026-12-18T10:00:01.000Z","message":{"role":"user","content":"hello from A"}}),
        json!({"type":"message","id":"B","parentId":"A","timestamp":"2026-12-18T10:00:02.000Z","message":{"role":"assistant","content":[{"type":"text","text":"hello from B"}]}}),
    );
    let err_cycle = store
        .import_jsonl_v3(&cyclic_v3, sid_cycle, writer, epoch)
        .expect_err("cyclic A -> B -> A graph must fail");
    match &err_cycle {
        SdkError::InvalidArgument(msg) => {
            assert!(
                msg.contains("CycleDetected"),
                "expected CycleDetected error marker, got: {msg}"
            );
        }
        other => panic!("expected SdkError::InvalidArgument(CycleDetected...), got {other:?}"),
    }
    assert_store_completely_empty_for_session(&store, sid_cycle);

    // 2b. Wrong version (`version: 99`).
    let sid_ver = SessionId::new(202);
    let wrong_version_v3 = format!(
        "{}\n{}\n",
        json!({"type":"session","version":99,"id":"future-sess","cwd":"/home/oms","timestamp":"2026-12-18T10:00:00.000Z"}),
        json!({"type":"message","id":"e1","parentId":null,"timestamp":"2026-12-18T10:00:01.000Z","message":{"role":"user","content":"hi"}}),
    );
    let err_ver = store
        .import_jsonl_v3(&wrong_version_v3, sid_ver, writer, epoch)
        .expect_err("version: 99 must be rejected");
    match &err_ver {
        SdkError::InvalidArgument(msg) => {
            assert!(
                msg.contains("UnsupportedVersion") && msg.contains("99"),
                "expected UnsupportedVersion mentioning 99, got: {msg}"
            );
        }
        other => panic!("expected SdkError::InvalidArgument(UnsupportedVersion...), got {other:?}"),
    }
    assert_store_completely_empty_for_session(&store, sid_ver);

    // 2c. Malformed JSON line after valid header and valid early entries (must write ZERO rows!).
    let sid_corrupt = SessionId::new(203);
    let slot = format_v3_title_slot("Corrupt Session", None, "2026-12-18T10:00:00.000Z")
        .expect("format slot");
    let malformed_v3 = format!(
        "{slot}{}\n{}\n{}\n",
        json!({"type":"session","version":3,"id":"corrupt-sess","cwd":"/home/oms","timestamp":"2026-12-18T10:00:00.000Z"}),
        json!({"type":"message","id":"ok-1","parentId":null,"timestamp":"2026-12-18T10:00:01.000Z","message":{"role":"user","content":"valid first message"}}),
        r#"{"type":"message","id":"broken-2","parentId":"ok-1", TRUNCATED_GARBAGE"#,
    );
    let err_corrupt = store
        .import_jsonl_v3(&malformed_v3, sid_corrupt, writer, epoch)
        .expect_err("malformed JSONL line must be rejected");
    match &err_corrupt {
        SdkError::InvalidArgument(msg) => {
            assert!(
                msg.contains("InvalidFormat"),
                "expected InvalidFormat error marker, got: {msg}"
            );
        }
        other => panic!("expected SdkError::InvalidArgument(InvalidFormat...), got {other:?}"),
    }
    assert_store_completely_empty_for_session(&store, sid_corrupt);
    assert_eq!(
        store.load_header(sid_corrupt).await.expect("load_header"),
        None
    );
}

/// Test 3:
/// `export_jsonl_v4` -> `import_jsonl_v4` lossless roundtrip into a fresh `SqliteSessionStore`
/// (including `SessionHeader`, session title, `canonical_transcript` arena `(seq, parent_seq)`,
/// `CanonicallyAdopted` `InjectionReceipt`s with frozen rendered content blobs, `RetentionRecord`
/// outbox metadata, and `JournalEntry` execution history), plus strict format separation from `v3`!
#[tokio::test]
async fn test_3_jsonl_v4_export_import_lossless_roundtrip_with_frozen_receipts() {
    let src_store = SqliteSessionStore::open_in_memory().expect("open source store");
    let sid = SessionId::new(301);
    let bid = BranchId::new(1);
    let src_writer = EngineId::new(11);
    let src_epoch = LeaseEpoch::new(2);

    let initial_header = SessionHeader {
        session_id: sid,
        active_branch_id: bid,
        revision: 0,
        lease_holder: src_writer,
        lease_epoch: src_epoch,
        context_scope: ExecutionContextScope::Session {
            session_id: sid,
            branch_id: bid,
        },
        schema_version: Version::new(0, 1, 0),
        created_at_unix_ms: 1_766_050_000_000,
        updated_at_unix_ms: 1_766_050_000_000,
    };
    src_store
        .create_session(initial_header, src_writer, src_epoch)
        .expect("create source session");

    let mut fence = StorageFence {
        session_id: sid,
        branch_id: bid,
        writer_id: src_writer,
        expected_rev: 0,
        expected_lease_epoch: src_epoch,
    };

    // 1. Set human-readable session title.
    fence.expected_rev = src_store
        .update_title(&fence, "OMS v2 Lossless JSONL v4 Session")
        .expect("update_title");

    // 2. Persist a frozen memory contribution blob + receipt and drive its full legal lifecycle:
    //    `Frozen -> Submitted -> Acknowledged -> CanonicallyAdopted` (via `commit_exchange_atomic`).
    let frozen_memory_bytes =
        b"<memory_recall id=\"mem-42\">Always enforce fenced CAS in BEGIN IMMEDIATE.</memory_recall>";
    let mem_digest = ContentDigest::sha256_of(frozen_memory_bytes);
    let mem_blob_ref = blob_ref_for_digest(&mem_digest).expect("valid blob ref");
    let frozen_receipt = InjectionReceipt {
        injection_id: "inj-v4-roundtrip-001".to_owned(),
        module_digest: ArtifactDigest::sha256_of(b"oms-memory-mnemopi-v0.1.0"),
        config_digest: ContentDigest::sha256_of(b"mnemopi-config-v1"),
        renderer_version: Version::new(0, 1, 0),
        placement: PromptRegion::SessionStartMemory,
        ordering_key: "02:00000100:oms-memory-mnemopi:inj-v4-roundtrip-001".to_owned(),
        rendered_content_ref: mem_blob_ref.clone(),
        rendered_content_digest: mem_digest.clone(),
        visibility_scope: ExecutionContextScope::Session {
            session_id: sid,
            branch_id: bid,
        },
        delivery_state: DeliveryState::Frozen,
        delivered_at_unix_ms: None,
    };

    fence.expected_rev = src_store
        .store_frozen_receipt(&fence, &frozen_receipt, frozen_memory_bytes)
        .expect("store_frozen_receipt");

    let (rev_sub, _) = src_store
        .transition_injection_receipt(
            &fence,
            &frozen_receipt.injection_id,
            DeliveryState::Submitted,
            None,
        )
        .expect("transition Submitted");
    fence.expected_rev = rev_sub;

    let (rev_ack, acked_receipt) = src_store
        .transition_injection_receipt(
            &fence,
            &frozen_receipt.injection_id,
            DeliveryState::Acknowledged,
            Some(1_766_050_001_500),
        )
        .expect("transition Acknowledged");
    fence.expected_rev = rev_ack;

    // Also persist a session-scoped image blob referenced by the user message.
    let img_bytes = b"\x89PNG\r\n\x1a\nsynthetic-diagram-payload";
    let img_digest = ContentDigest::sha256_of(img_bytes);
    let img_blob_ref = src_store
        .store_blob_scoped(&session_blob_scope(sid), &img_digest, img_bytes)
        .expect("store scoped image blob");

    // 3. Commit Turn 1 User + Assistant (with ToolCall) + Tool (with ToolResult) exchanges,
    //    adopting the `InjectionReceipt` and enqueueing `RetentionRecord`s!
    let msg1 = CanonicalMessage {
        entry_id: 1,
        parent_entry_id: None,
        turn_id: TurnId::new(1),
        role: MessageRole::User,
        content: vec![
            ContentBlock::Text {
                text: "Verify the architecture diagram and run diagnostics.".to_owned(),
            },
            ContentBlock::ImageRef {
                blob_ref: img_blob_ref.clone(),
                media_type: "image/png".to_owned(),
            },
        ],
        created_at_unix_ms: 1_766_050_002_000,
        injection_receipts: vec![acked_receipt],
    };
    let j1_payload = json!({ "kind": "user_turn_committed", "entry_id": 1 });
    let j1 = JournalEntry {
        journal_seq: 1,
        session_id: sid,
        branch_id: bid,
        turn_id: TurnId::new(1),
        effect_id: None,
        logical_call_id: None,
        state: EffectLifecycleState::Recorded,
        payload_digest: ContentDigest::sha256_of(j1_payload.to_string().as_bytes()),
        payload_json: j1_payload,
        recorded_at_unix_ms: 1_766_050_002_000,
    };
    let ret1_payload = b"retention-exchange-1-payload";
    let ret1_digest = ContentDigest::sha256_of(ret1_payload);
    let ret1_blob_ref = src_store
        .store_blob(&ret1_digest, ret1_payload)
        .await
        .expect("store retention payload blob");
    let ret_key_1 =
        IdempotencyKey::new("exchange:1:oms-memory-mnemopi").expect("idempotency key 1");
    let ret1 = RetentionRecord {
        idempotency_key: ret_key_1.clone(),
        exchange_entry_id: 1,
        module_id: ModuleId::new("oms-memory-mnemopi").expect("module id"),
        session_id: sid,
        branch_id: bid,
        status: RetentionStatus::RetentionRequested,
        payload_ref: ret1_blob_ref.clone(),
        created_at_unix_ms: 1_766_050_002_000,
        acknowledged_at_unix_ms: None,
    };

    fence.expected_rev = src_store
        .commit_exchange_atomic(&fence, msg1, j1, vec![ret1])
        .await
        .expect("commit msg1");

    // Acknowledge the first retention record so we verify BOTH Acknowledged and Requested statuses!
    assert!(
        src_store
            .ack_retention_at(&fence, &ret_key_1, 1_766_050_002_500)
            .expect("ack retention 1")
    );

    let call_id = LogicalCallId::new(1);
    let prov_call_id = ProviderCallId::new("call_diag_01").expect("provider call id");
    let msg2 = CanonicalMessage {
        entry_id: 2,
        parent_entry_id: Some(1),
        turn_id: TurnId::new(1),
        role: MessageRole::Assistant,
        content: vec![
            ContentBlock::Text {
                text: "Running diagnostics now.".to_owned(),
            },
            ContentBlock::ToolCall(ToolCallSpec {
                logical_call_id: call_id,
                provider_call_id: Some(prov_call_id.clone()),
                provider_item_id: None,
                execution_owner: ExecutionOwner::Host,
                tool_name: "check_health".to_owned(),
                arguments_json: json!({ "verbose": true }),
            }),
        ],
        created_at_unix_ms: 1_766_050_003_000,
        injection_receipts: Vec::new(),
    };
    let j2_payload = json!({ "kind": "assistant_tool_call", "entry_id": 2 });
    let j2 = JournalEntry {
        journal_seq: 2,
        session_id: sid,
        branch_id: bid,
        turn_id: TurnId::new(1),
        effect_id: Some(EffectId::new(1)),
        logical_call_id: Some(call_id),
        state: EffectLifecycleState::Recorded,
        payload_digest: ContentDigest::sha256_of(j2_payload.to_string().as_bytes()),
        payload_json: j2_payload,
        recorded_at_unix_ms: 1_766_050_003_000,
    };
    fence.expected_rev = src_store
        .commit_exchange_atomic(&fence, msg2, j2, Vec::new())
        .await
        .expect("commit msg2");

    let msg3 = CanonicalMessage {
        entry_id: 3,
        parent_entry_id: Some(2),
        turn_id: TurnId::new(1),
        role: MessageRole::Tool,
        content: vec![ContentBlock::ToolResult(ToolResultBlock {
            logical_call_id: call_id,
            provider_call_id: Some(prov_call_id),
            provider_item_id: None,
            tool_name: "check_health".to_owned(),
            outcome: ToolOutcome::Completed {
                output: ToolOutput::text("all subsystems nominal"),
            },
        })],
        created_at_unix_ms: 1_766_050_004_000,
        injection_receipts: Vec::new(),
    };
    let j3_payload = json!({ "kind": "tool_result_recorded", "entry_id": 3 });
    let j3 = JournalEntry {
        journal_seq: 3,
        session_id: sid,
        branch_id: bid,
        turn_id: TurnId::new(1),
        effect_id: Some(EffectId::new(1)),
        logical_call_id: Some(call_id),
        state: EffectLifecycleState::Recorded,
        payload_digest: ContentDigest::sha256_of(j3_payload.to_string().as_bytes()),
        payload_json: j3_payload,
        recorded_at_unix_ms: 1_766_050_004_000,
    };
    let ret2 = RetentionRecord {
        idempotency_key: IdempotencyKey::new("exchange:3:oms-memory-mnemopi")
            .expect("idempotency key 2"),
        exchange_entry_id: 3,
        module_id: ModuleId::new("oms-memory-mnemopi").expect("module id"),
        session_id: sid,
        branch_id: bid,
        status: RetentionStatus::RetentionRequested,
        payload_ref: ret1_blob_ref.clone(),
        created_at_unix_ms: 1_766_050_004_000,
        acknowledged_at_unix_ms: None,
    };
    let final_rev = src_store
        .commit_exchange_atomic(&fence, msg3, j3, vec![ret2])
        .await
        .expect("commit msg3");

    // 4. Export to JSONL v4 and verify distinct v4 envelope header (`RFC-0001 §8.2`).
    let exported_v4 = src_store.export_jsonl_v4(sid).expect("export_jsonl_v4");
    let first_line = exported_v4.lines().next().expect("non-empty v4 export");
    let first_val: Value = serde_json::from_str(first_line).expect("valid JSON line 1");
    assert_eq!(first_val["type"], json!(JSONL_V4_HEADER_TYPE));
    assert_eq!(first_val["schema_version"], json!(JSONL_V4_SCHEMA_VERSION));

    // Legacy v3 importer MUST reject a JSONL v4 document (RFC-0001 §8.2 format separation).
    let v3_reject = src_store
        .import_jsonl_v3(&exported_v4, SessionId::new(999), src_writer, src_epoch)
        .expect_err("v3 importer must reject v4 format");
    assert!(matches!(v3_reject, SdkError::InvalidArgument(_)));

    // 5. Import into a fresh `SqliteSessionStore` under a new writer lease and verify lossless state!
    let dst_store = SqliteSessionStore::open_in_memory().expect("open fresh destination store");
    let dst_writer = EngineId::new(42);
    let dst_epoch = LeaseEpoch::new(9);

    let imported_header = dst_store
        .import_jsonl_v4(&exported_v4, dst_writer, dst_epoch)
        .expect("import_jsonl_v4 into fresh store");

    let src_header = src_store
        .load_header(sid)
        .await
        .expect("load src header")
        .expect("src header exists");
    assert_eq!(imported_header.session_id, src_header.session_id);
    assert_eq!(
        imported_header.active_branch_id,
        src_header.active_branch_id
    );
    assert_eq!(imported_header.revision, final_rev);
    assert_eq!(imported_header.revision, src_header.revision);
    assert_eq!(imported_header.context_scope, src_header.context_scope);
    assert_eq!(imported_header.schema_version, src_header.schema_version);
    assert_eq!(
        imported_header.created_at_unix_ms,
        src_header.created_at_unix_ms
    );
    assert_eq!(
        imported_header.updated_at_unix_ms,
        src_header.updated_at_unix_ms
    );
    assert_eq!(imported_header.lease_holder, dst_writer);
    assert_eq!(imported_header.lease_epoch, dst_epoch);

    assert_eq!(
        dst_store.get_title(sid).expect("dst title"),
        src_store.get_title(sid).expect("src title")
    );
    assert_eq!(
        dst_store
            .load_transcript(sid, bid)
            .await
            .expect("dst transcript"),
        src_store
            .load_transcript(sid, bid)
            .await
            .expect("src transcript")
    );

    // Exact `(seq, parent_seq)` arena pointers preserved losslessly!
    let src_arena = src_store.load_transcript_arena(sid).expect("src arena");
    let dst_arena = dst_store.load_transcript_arena(sid).expect("dst arena");
    assert_eq!(dst_arena, src_arena);
    assert_eq!(dst_arena.len(), 3);
    assert_eq!((dst_arena[0].seq, dst_arena[0].parent_seq), (1, None));
    assert_eq!((dst_arena[1].seq, dst_arena[1].parent_seq), (2, Some(1)));
    assert_eq!((dst_arena[2].seq, dst_arena[2].parent_seq), (3, Some(2)));

    // Adopted InjectionReceipts AND their frozen content blobs roundtrip byte-for-byte!
    assert_eq!(
        dst_store
            .load_adopted_receipt_records(sid, bid)
            .expect("dst receipt records"),
        src_store
            .load_adopted_receipt_records(sid, bid)
            .expect("src receipt records")
    );
    let restored_frozen_bytes = dst_store
        .load_receipt_content("inj-v4-roundtrip-001", sid)
        .expect("load frozen receipt content from destination store");
    assert_eq!(restored_frozen_bytes.as_slice(), frozen_memory_bytes);

    // Scoped image blob & unscoped retention blob also roundtrip with scope isolation preserved!
    assert_eq!(
        dst_store
            .load_blob_scoped(&img_blob_ref, &session_blob_scope(sid))
            .expect("load scoped image blob"),
        img_bytes
    );
    assert!(matches!(
        dst_store.load_blob_scoped(&img_blob_ref, "session:999999"),
        Err(SdkError::CapabilityDenied(_))
    ));
    assert_eq!(
        dst_store
            .load_blob(&ret1_blob_ref)
            .await
            .expect("load retention blob"),
        ret1_payload
    );

    // RetentionRecord metadata (both BackendAcknowledged and RetentionRequested) & journal preserved!
    assert_eq!(
        dst_store
            .load_all_retention(sid)
            .expect("dst all retention"),
        src_store
            .load_all_retention(sid)
            .expect("src all retention")
    );
    assert_eq!(
        dst_store
            .load_pending_retention(sid)
            .expect("dst pending retention"),
        src_store
            .load_pending_retention(sid)
            .expect("src pending retention")
    );
    assert_eq!(
        dst_store
            .load_pending_retention(sid)
            .expect("dst pending retention")
            .len(),
        1
    );
    assert_eq!(
        dst_store.load_journal(sid).await.expect("dst journal"),
        src_store.load_journal(sid).await.expect("src journal")
    );

    // Re-exporting from a store imported under identical writer/epoch yields identical JSONL v4!
    let mirror_store = SqliteSessionStore::open_in_memory().expect("open mirror store");
    mirror_store
        .import_jsonl_v4(&exported_v4, src_writer, src_epoch)
        .expect("mirror import");
    let reexported_v4 = mirror_store.export_jsonl_v4(sid).expect("re-export v4");
    assert_eq!(reexported_v4, exported_v4);
}

/// Test 4:
/// Edge cases for JSONL v3 import:
/// - Out-of-order journal DAG entries (child appears physically before parent without cycle) still
///   produce strictly increasing `parent_seq < seq` arena rows,
/// - Interrupted assistant `toolCall` without a recorded `toolResult` synthesizes `OutcomeUnknown`
///   (and `Cancelled { non_execution_proven: false }` when `stopReason == "aborted"`),
/// - Base64 `image` block persists a verified session-scoped SHA-256 blob,
/// - Explicit `activeLeafId: null` clears the active branch leaf cleanly.
#[tokio::test]
async fn test_4_v3_out_of_order_dag_interrupted_tool_calls_image_blobs_and_cleared_leaf() {
    let store = SqliteSessionStore::open_in_memory().expect("open in-memory store");
    let writer = EngineId::new(3);
    let epoch = LeaseEpoch::new(1);

    // `"OMS"` in standard Base64 is `"T01T"`.
    let sid = SessionId::new(401);
    let v3_doc = format!(
        "{}\n{}\n{}\n{}\n",
        json!({"type":"session","version":3,"id":"edge-v3","cwd":"/workspace","timestamp":"2026-12-18T11:00:00.000Z"}),
        // Child physically precedes root parent in file order (replica/merge ordering), plus trailing leaf selects it.
        json!({
            "type":"message",
            "id":"child-a1",
            "parentId":"root-u1",
            "timestamp":"2026-12-18T11:00:02.000Z",
            "message":{
                "role":"assistant",
                "provider":"openai",
                "model":"gpt-5",
                "stopReason":"tool_use",
                "content":[
                    {"type":"text","text":"Starting irreversible deploy..."},
                    {"type":"toolCall","id":"call_unpaired_crash","name":"deploy_service","arguments":{"env":"staging"}}
                ]
            }
        }),
        json!({
            "type":"message",
            "id":"root-u1",
            "parentId":null,
            "activeLeafId":"child-a1",
            "timestamp":"2026-12-18T11:00:01.000Z",
            "message":{
                "role":"user",
                "content":[
                    {"type":"text","text":"Deploy staging from diagram"},
                    {"type":"image","mimeType":"image/png","data":"T01T"}
                ]
            }
        }),
        // Off-branch metric confirming `child-a1` remains the active leaf.
        json!({
            "type":"model_usage",
            "id":"mu-1",
            "parentId":null,
            "activeLeafId":"child-a1",
            "timestamp":"2026-12-18T11:00:03.000Z",
            "purpose":"judge"
        }),
    );

    let report = store
        .import_jsonl_v3(&v3_doc, sid, writer, epoch)
        .expect("import edge-case v3");
    assert_eq!(report.active_leaf_id.as_deref(), Some("child-a1"));
    assert_eq!(report.imported_message_count, 3);
    assert_eq!(report.paired_tool_call_count, 1);

    // Duplicate import into the same `SessionId` must fail with `FenceConflict`.
    assert!(matches!(
        store.import_jsonl_v3(&v3_doc, sid, writer, epoch),
        Err(SdkError::FenceConflict(_))
    ));

    let msgs = store
        .load_transcript(sid, BranchId::initial())
        .await
        .expect("load transcript");
    assert_eq!(msgs.len(), 3);
    assert_eq!(msgs[0].role, MessageRole::User);
    match &msgs[0].content[1] {
        ContentBlock::ImageRef {
            blob_ref,
            media_type,
        } => {
            assert_eq!(media_type, "image/png");
            let loaded = store
                .load_blob_scoped(blob_ref, &session_blob_scope(sid))
                .expect("load decoded base64 image blob");
            assert_eq!(loaded, b"OMS");
        }
        other => panic!("expected ImageRef block, got {other:?}"),
    }

    // Unpaired interrupted tool call must synthesize `ToolOutcome::OutcomeUnknown`.
    assert_eq!(msgs[2].role, MessageRole::Tool);
    match &msgs[2].content[0] {
        ContentBlock::ToolResult(res) => {
            assert_eq!(res.logical_call_id, LogicalCallId::new(1));
            assert!(matches!(
                res.outcome,
                ToolOutcome::OutcomeUnknown {
                    last_observed_state: EffectLifecycleState::OutcomeUnknown,
                    ..
                }
            ));
        }
        other => panic!("expected synthesized ToolResult, got {other:?}"),
    }

    let arena = store.load_transcript_arena(sid).expect("arena");
    assert_eq!(arena.len(), 3);
    assert!(arena[1].parent_seq.expect("p1") < arena[1].seq);
    assert!(arena[2].parent_seq.expect("p2") < arena[2].seq);

    // Explicitly cleared leaf (`activeLeafId: null`) yields 0 active messages.
    let sid_cleared = SessionId::new(402);
    let cleared_v3 = format!(
        "{}\n{}\n{}\n",
        json!({"type":"session","version":3,"id":"cleared-v3","cwd":"/workspace","timestamp":"2026-12-18T11:10:00.000Z"}),
        json!({"type":"message","id":"m1","parentId":null,"timestamp":"2026-12-18T11:10:01.000Z","message":{"role":"user","content":"abandoned"}}),
        json!({"type":"custom","id":"clear-leaf","parentId":null,"activeLeafId":null,"timestamp":"2026-12-18T11:10:02.000Z","customType":"clear"}),
    );
    let rep_cleared = store
        .import_jsonl_v3(&cleared_v3, sid_cleared, writer, epoch)
        .expect("import cleared v3");
    assert_eq!(rep_cleared.active_leaf_id, None);
    assert_eq!(rep_cleared.imported_message_count, 0);
}

/// Test 5:
/// JSONL v4 validation & multi-session arena remapping:
/// - Rejects legacy v3 documents passed to `import_jsonl_v4`,
/// - Rejects tampered `oms_blob_v4` hex bytes failing SHA-256 verification with zero partial DB rows,
/// - Preserves erased `CanonicallyAdopted` receipt state (`erase_receipt_content`),
/// - Cleanly remaps colliding SQLite `seq` rowids when importing into a non-empty multi-session store.
#[tokio::test]
async fn test_5_v4_rejects_v3_and_tampered_blobs_and_supports_erased_receipts_and_seq_remap() {
    let store_a = SqliteSessionStore::open_in_memory().expect("open store_a");
    let writer = EngineId::new(5);
    let epoch = LeaseEpoch::new(1);

    // 5a. Legacy v3 input MUST be rejected by `import_jsonl_v4` (RFC-0001 §8.2).
    let legacy_v3 = format!(
        "{}\n",
        json!({"type":"session","version":3,"id":"v3-id","cwd":"/tmp","timestamp":"2026-12-18T10:00:00.000Z"})
    );
    let err_v3 = store_a
        .import_jsonl_v4(&legacy_v3, writer, epoch)
        .expect_err("v4 importer must reject v3 document");
    match err_v3 {
        SdkError::InvalidArgument(msg) => assert!(msg.contains("UnsupportedVersion")),
        other => panic!("expected InvalidArgument(UnsupportedVersion), got {other:?}"),
    }

    // 5b. Build a session with an adopted receipt, erase its content via deletion override,
    //     and verify roundtrip + tamper rejection + multi-session `seq` remapping.
    let sid = SessionId::new(501);
    let bid = BranchId::new(1);
    store_a
        .create_session(
            SessionHeader {
                session_id: sid,
                active_branch_id: bid,
                revision: 0,
                lease_holder: writer,
                lease_epoch: epoch,
                context_scope: ExecutionContextScope::Session {
                    session_id: sid,
                    branch_id: bid,
                },
                schema_version: Version::new(0, 1, 0),
                created_at_unix_ms: 1_766_060_000_000,
                updated_at_unix_ms: 1_766_060_000_000,
            },
            writer,
            epoch,
        )
        .expect("create session 501");

    let mut fence = StorageFence {
        session_id: sid,
        branch_id: bid,
        writer_id: writer,
        expected_rev: 0,
        expected_lease_epoch: epoch,
    };

    let kept_bytes = b"kept-receipt-payload";
    let kept_digest = ContentDigest::sha256_of(kept_bytes);
    let kept_rec = InjectionReceipt {
        injection_id: "inj-kept".to_owned(),
        module_digest: ArtifactDigest::sha256_of(b"mod"),
        config_digest: ContentDigest::sha256_of(b"cfg"),
        renderer_version: Version::new(0, 1, 0),
        placement: PromptRegion::TurnLocalRecall,
        ordering_key: "01:inj-kept".to_owned(),
        rendered_content_ref: blob_ref_for_digest(&kept_digest).expect("ref"),
        rendered_content_digest: kept_digest,
        visibility_scope: ExecutionContextScope::UserGlobal,
        delivery_state: DeliveryState::Frozen,
        delivered_at_unix_ms: None,
    };
    let erased_bytes = b"sensitive-erased-payload";
    let erased_digest = ContentDigest::sha256_of(erased_bytes);
    let erased_rec = InjectionReceipt {
        injection_id: "inj-erased".to_owned(),
        module_digest: ArtifactDigest::sha256_of(b"mod"),
        config_digest: ContentDigest::sha256_of(b"cfg"),
        renderer_version: Version::new(0, 1, 0),
        placement: PromptRegion::TurnLocalRecall,
        ordering_key: "02:inj-erased".to_owned(),
        rendered_content_ref: blob_ref_for_digest(&erased_digest).expect("ref"),
        rendered_content_digest: erased_digest,
        visibility_scope: ExecutionContextScope::UserGlobal,
        delivery_state: DeliveryState::Frozen,
        delivered_at_unix_ms: None,
    };

    for (rec, bytes) in [
        (&kept_rec, &kept_bytes[..]),
        (&erased_rec, &erased_bytes[..]),
    ] {
        fence.expected_rev = store_a
            .store_frozen_receipt(&fence, rec, bytes)
            .expect("store frozen");
        fence.expected_rev = store_a
            .transition_injection_receipt(&fence, &rec.injection_id, DeliveryState::Submitted, None)
            .expect("sub")
            .0;
        fence.expected_rev = store_a
            .transition_injection_receipt(
                &fence,
                &rec.injection_id,
                DeliveryState::Acknowledged,
                Some(1_766_060_000_500),
            )
            .expect("ack")
            .0;
    }

    for idx in 1..=2u64 {
        let msg = CanonicalMessage {
            entry_id: idx,
            parent_entry_id: if idx == 1 { None } else { Some(idx - 1) },
            turn_id: TurnId::new(1),
            role: if idx == 1 {
                MessageRole::User
            } else {
                MessageRole::Assistant
            },
            content: vec![ContentBlock::Text {
                text: format!("turn message {idx}"),
            }],
            created_at_unix_ms: 1_766_060_001_000 + idx,
            injection_receipts: Vec::new(),
        };
        let jp = json!({"idx": idx});
        let je = JournalEntry {
            journal_seq: idx,
            session_id: sid,
            branch_id: bid,
            turn_id: TurnId::new(1),
            effect_id: None,
            logical_call_id: None,
            state: EffectLifecycleState::Recorded,
            payload_digest: ContentDigest::sha256_of(jp.to_string().as_bytes()),
            payload_json: jp,
            recorded_at_unix_ms: 1_766_060_001_000 + idx,
        };
        fence.expected_rev = store_a
            .commit_exchange_atomic(&fence, msg, je, Vec::new())
            .await
            .expect("commit");
    }

    store_a
        .erase_receipt_content(&fence, "inj-erased")
        .expect("erase receipt content");

    let exported = store_a.export_jsonl_v4(sid).expect("export v4");

    // Tampering with the kept blob's hex payload must fail SHA-256 verification with zero rows!
    let tampered = exported.replace(
        &hex::encode(kept_bytes),
        &hex::encode(b"tampered-receipt-payload"),
    );
    assert_ne!(tampered, exported);
    let tamper_target = SqliteSessionStore::open_in_memory().expect("open tamper target");
    assert!(
        tamper_target
            .import_jsonl_v4(&tampered, writer, epoch)
            .is_err()
    );
    assert_store_completely_empty_for_session(&tamper_target, sid);

    // Import into a non-empty store that already has another session occupying `seq = 1..=2`.
    let shared_store = SqliteSessionStore::open_in_memory().expect("open shared store");
    let pre_v3 = format!(
        "{}\n{}\n{}\n",
        json!({"type":"session","version":3,"id":"pre","cwd":"/tmp","timestamp":"2026-12-18T10:00:00.000Z"}),
        json!({"type":"message","id":"p1","parentId":null,"timestamp":"2026-12-18T10:00:01.000Z","message":{"role":"user","content":"one"}}),
        json!({"type":"message","id":"p2","parentId":"p1","timestamp":"2026-12-18T10:00:02.000Z","message":{"role":"assistant","content":[{"type":"text","text":"two"}]}}),
    );
    shared_store
        .import_jsonl_v3(&pre_v3, SessionId::new(500), writer, epoch)
        .expect("seed existing session occupying seq 1..=2");

    shared_store
        .import_jsonl_v4(&exported, writer, epoch)
        .expect("import v4 into non-empty store with seq remapping");

    let remapped_arena = shared_store
        .load_transcript_arena(sid)
        .expect("load remapped arena");
    assert_eq!(remapped_arena.len(), 2);
    assert!(remapped_arena[0].seq > 2);
    assert_eq!(remapped_arena[0].parent_seq, None);
    assert_eq!(remapped_arena[1].parent_seq, Some(remapped_arena[0].seq));
    assert!(remapped_arena[1].parent_seq.expect("parent_seq") < remapped_arena[1].seq);

    // Kept receipt content loads; erased receipt stays erased!
    assert_eq!(
        shared_store
            .load_receipt_content("inj-kept", sid)
            .expect("kept receipt bytes"),
        kept_bytes
    );
    assert!(matches!(
        shared_store.load_receipt_content("inj-erased", sid),
        Err(SdkError::NotFound(_))
    ));
    let recs = shared_store
        .load_adopted_receipt_records(sid, bid)
        .expect("adopted records");
    assert_eq!(recs.len(), 2);
    assert!(!recs[0].erased);
    assert!(recs[1].erased);
}

const WRITER: EngineId = EngineId::new(5);
const EPOCH: LeaseEpoch = LeaseEpoch::new(1);

/// A v4 export of a session with ID 601 and two messages.
fn small_v4_export() -> String {
    let store = SqliteSessionStore::open_in_memory().expect("open store");
    let v3 = format!(
        "{}\n{}\n{}\n",
        json!({"type":"session","version":3,"id":"small","cwd":"/tmp","timestamp":"2026-12-18T10:00:00.000Z"}),
        json!({"type":"message","id":"p1","parentId":null,"timestamp":"2026-12-18T10:00:01.000Z","message":{"role":"user","content":"one"}}),
        json!({"type":"message","id":"p2","parentId":"p1","timestamp":"2026-12-18T10:00:02.000Z","message":{"role":"assistant","content":[{"type":"text","text":"two"}]}}),
    );
    store
        .import_jsonl_v3(&v3, SessionId::new(601), WRITER, EPOCH)
        .expect("import v3");
    store.export_jsonl_v4(SessionId::new(601)).expect("export")
}

/// Change each JSON line of `jsonl`.
fn edit_lines(jsonl: &str, mut edit: impl FnMut(&mut Value)) -> String {
    let mut out = String::new();
    for line in jsonl.lines() {
        let mut value: Value = serde_json::from_str(line).expect("JSON line");
        edit(&mut value);
        out.push_str(&value.to_string());
        out.push('\n');
    }
    out
}

/// Every line of a file that was cut off at a line end is valid by itself, so only the number of
/// records shows that some are missing.
#[test]
fn a_v4_file_that_was_cut_off_is_not_imported() {
    let sid = SessionId::new(601);
    let exported = small_v4_export();
    let complete_lines: Vec<&str> = exported.lines().collect();
    assert_eq!(complete_lines.len(), 3);

    for kept in 1..complete_lines.len() {
        let cut = format!("{}\n", complete_lines[..kept].join("\n"));
        let store = SqliteSessionStore::open_in_memory().expect("open store");
        let error = store
            .import_jsonl_v4(&cut, WRITER, EPOCH)
            .expect_err("records are missing");
        assert!(error.to_string().contains("incomplete"), "{error}");
        assert_store_completely_empty_for_session(&store, sid);
    }

    // Older builds wrote no number.
    let older = edit_lines(&exported, |line| {
        if let Some(fields) = line.as_object_mut() {
            fields.remove("record_count");
        }
    });
    assert!(!older.contains("record_count"));
    let store = SqliteSessionStore::open_in_memory().expect("open store");
    store
        .import_jsonl_v4(&older, WRITER, EPOCH)
        .expect("import a file of an older build");
    assert_eq!(store.load_transcript_arena(sid).expect("arena").len(), 2);
}

/// SQLite numbers new transcript rows above the highest one of the whole database. A file with the
/// highest possible number must not take the remaining ones away from the other sessions.
#[test]
fn an_import_leaves_row_numbers_for_other_sessions() {
    let highest = i64::MAX.unsigned_abs();
    let hostile = edit_lines(&small_v4_export(), |line| {
        if line["type"] == json!("oms_transcript_entry_v4") {
            let is_last = line["entry_id"] == json!(2);
            line["seq"] = json!(if is_last { highest } else { highest - 1 });
            if is_last {
                line["parent_seq"] = json!(highest - 1);
            }
        }
    });
    let store = SqliteSessionStore::open_in_memory().expect("open store");
    store
        .import_jsonl_v4(&hostile, WRITER, EPOCH)
        .expect("import with renumbered rows");
    let arena = store
        .load_transcript_arena(SessionId::new(601))
        .expect("arena");
    assert_eq!(arena[1].parent_seq, Some(arena[0].seq));

    let v3 = format!(
        "{}\n{}\n",
        json!({"type":"session","version":3,"id":"next","cwd":"/tmp","timestamp":"2026-12-18T10:00:00.000Z"}),
        json!({"type":"message","id":"n1","parentId":null,"timestamp":"2026-12-18T10:00:01.000Z","message":{"role":"user","content":"next"}}),
    );
    store
        .import_jsonl_v3(&v3, SessionId::new(602), WRITER, EPOCH)
        .expect("another session can still add messages");
}

/// New sessions get the ID after the highest one.
#[test]
fn an_import_leaves_session_ids_for_new_sessions() {
    let sid = SessionId::new(i64::MAX.unsigned_abs());
    let hostile = edit_lines(&small_v4_export(), |line| {
        if line["type"] == json!(JSONL_V4_HEADER_TYPE) {
            line["header"]["session_id"] = json!(sid.as_u64());
        }
    });
    let store = SqliteSessionStore::open_in_memory().expect("open store");
    let error = store
        .import_jsonl_v4(&hostile, WRITER, EPOCH)
        .expect_err("no higher ID would be left");
    assert!(error.to_string().contains("too large"), "{error}");
    assert_store_completely_empty_for_session(&store, sid);
}

/// `oh-my-soup` keeps large images outside of the session file. The text of the reference is not
/// image data, and a provider would refuse it with every later request.
#[tokio::test]
async fn a_v3_image_outside_of_the_file_becomes_a_note() {
    let reference = format!("blob:sha256:{}", "ab".repeat(32));
    let v3 = format!(
        "{}\n{}\n",
        json!({"type":"session","version":3,"id":"image","cwd":"/tmp","timestamp":"2026-12-18T10:00:00.000Z"}),
        json!({"type":"message","id":"i1","parentId":null,"timestamp":"2026-12-18T10:00:01.000Z","message":{"role":"user","content":[
            {"type":"image","mimeType":"image/png","data":reference},
            {"type":"image","mimeType":"image/png","data":"T01T"}
        ]}}),
    );
    let store = SqliteSessionStore::open_in_memory().expect("open store");
    let sid = SessionId::new(603);
    store
        .import_jsonl_v3(&v3, sid, WRITER, EPOCH)
        .expect("import v3");

    let messages = store
        .load_transcript(sid, BranchId::initial())
        .await
        .expect("transcript");
    let [ContentBlock::Text { text }, ContentBlock::ImageRef { .. }] =
        messages[0].content.as_slice()
    else {
        panic!(
            "expected a note and an image, got {:?}",
            messages[0].content
        );
    };
    assert!(text.contains("image omitted"), "{text}");
}
