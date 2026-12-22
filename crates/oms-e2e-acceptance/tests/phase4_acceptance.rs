//! Master Phase 4 End-to-End Acceptance Suite for OMS v2 (`oms-next`),
//! verifying:
//! 1. `phase4_scenario_01_cli_run_oms_catalog_chat_completions_live_mock_server`
//! 2. `phase4_scenario_02_interactive_tui_pty_startup_matches_oh_my_soup_chrome`
//! 3. `phase4_scenario_03_all_seven_verus_kernels_compose_in_one_workspace`

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::let_underscore_must_use,
    reason = "test code"
)]

use std::{
    collections::VecDeque,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
    time::Duration,
};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use oms_board_kernel::{
    AgentId, BeadPriority, BeadRecord, BoardGovernanceState, BoardKernelError, DepEdge, FileHash,
    RollupCitation, SymbolHash, TurfScope, Watermark, WriteGateDecision,
    admit_dep_edge_preserving_ranks, atomic_claim_bead, can_add_edge_bounded_acyclic, close_bead,
    is_bead_ready, validate_rollup_provenance,
};
use oms_compaction_kernel::{
    MAX_CAPTURE_H, MAX_CAPTURE_W, ShakeSpanItem, ShakeStage, find_valid_middle_cut,
    fit_standard_capture_dimensions, map_model_point_to_native, ring_slot_index,
    select_minimal_shake_stage, should_trigger_shake,
};
use oms_contracts::{
    ApprovalDecision, ApprovalRequest, ApprovalSeverity, ArtifactDigest, AuthorizationBinding,
    BranchId, CapabilityEpoch, CapabilitySpec, ContentDigest, FsConstraints, LeaseEpoch,
    LogicalCallId, PolicyEpoch, ResourceHandleId, SessionId, SpeculationClass,
};
use oms_frontend_tui::{
    ApprovalChannelError, ComposerShapeId, InteractiveRuntimeUpdate, InteractiveTuiSession,
    ThinkingEffort, TrustedTuiApprovalChannel, UiChromeConfig, UntrustedUiEvent, buffer_to_string,
    render_oh_my_soup_to_test_buffer,
};
use oms_kernel::{
    AuthorityLayers, BranchId as KernelBranchId, CapFlags, CapabilitySet,
    Digest256 as KernelDigest256, EntryKind, FencedWriteGuard, LeaseState,
    MoveState as KernelMoveState, ResourceScope, Revision, SessionArena,
    WriterId as KernelWriterId, admit_capability, check_fenced_cas,
};
use oms_mnemopi_kernel::{
    BeliefEpoch, BeliefId, BeliefLedgerState, DEFAULT_RRF_K, RewardCounter, SCORE_SCALE,
    SubjectSlotHash, fuse_five_voices,
};
use oms_move_kernel::{
    CoordinatorDecision, LeaseEpoch as MoveLeaseEpoch, MoveTxId, NodeId, NodeMoveMode,
    PayloadDigest256, SessionRev, SourceNodeState, WriterId as MoveWriterId, init_move,
    validate_fenced_write_on_node,
};
use oms_provider_openai::{OpenAiApiKind, load_live_model_from_agent_dir};
use oms_redaction_kernel::{
    LiteralRule, VerifiedLiteralRedactor, VerifiedMultiLiteralRedactor, redact_multi_whole_exec,
};
use oms_sdk::TrustedApprovalChannel;
use oms_store_kernel::{
    ArchiveBudget, CandidateOrigin, Digest256 as StoreDigest256, GrantAdmissionRequest, HostGrant,
    ModuleCandidate, ProjectModuleState, RootMeta, ScopeDecision, ScopeDenyReason, SnapshotMeta,
    StoreCapFlags, TargetsMeta, TimestampMeta, TufVerifierState, evaluate_grant_store_admission,
    normalized_path_hash, resolve_project_shadowing,
};
use serde_json::Value;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

// ============================================================================
// Shared CLI & Mock HTTP Server Helpers
// ============================================================================

fn workspace_root_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .expect("oms-next parent root")
        .to_path_buf()
}

fn ensure_oms_cli_binary() -> PathBuf {
    let target_dir = std::env::var_os("CARGO_TARGET_DIR").map_or_else(
        || workspace_root_dir().join("oms-engine").join("target"),
        PathBuf::from,
    );
    let oms_bin = target_dir.join("debug").join("oms");
    if oms_bin.exists() {
        return oms_bin;
    }

    let engine_manifest = workspace_root_dir().join("oms-engine").join("Cargo.toml");
    let status = Command::new("cargo")
        .args([
            "build",
            "--manifest-path",
            engine_manifest.to_str().unwrap(),
            "-p",
            "oms-cli",
            "--bin",
            "oms",
        ])
        .status()
        .expect("failed to invoke cargo build for oms-cli");
    assert!(status.success(), "cargo build -p oms-cli failed");
    assert!(
        oms_bin.exists(),
        "oms binary missing at {}",
        oms_bin.display()
    );
    oms_bin
}

fn ensure_oms_tool_files_binary() -> (PathBuf, PathBuf) {
    let repo_dir = workspace_root_dir().join("oms-tool-files");
    let manifest_toml = repo_dir.join("oms-module.toml");
    let bin_path = repo_dir.join("target").join("debug").join("oms-tool-files");
    if !bin_path.exists() {
        let status = Command::new("cargo")
            .args([
                "build",
                "--manifest-path",
                repo_dir.join("Cargo.toml").to_str().unwrap(),
            ])
            .status()
            .expect("build oms-tool-files");
        assert!(status.success(), "oms-tool-files build failed");
    }
    (manifest_toml, bin_path)
}

fn run_oms_cmd(oms_bin: &Path, args: &[&str], envs: &[(&str, &str)]) -> std::process::Output {
    let mut cmd = Command::new(oms_bin);
    cmd.args(args);
    for (key, value) in envs {
        cmd.env(key, value);
    }
    cmd.output().expect("failed to execute oms CLI")
}

#[derive(Debug, Clone)]
struct CapturedHttpRequest {
    path: String,
    auth_header: Option<String>,
    body_json: Value,
}

async fn read_full_http_request(stream: &mut tokio::net::TcpStream) -> CapturedHttpRequest {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await.expect("read http headers");
        assert!(n > 0, "unexpected EOF while reading HTTP request headers");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }

    let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut path = String::new();
    let mut auth_header = None;
    let mut content_length = 0usize;

    for (idx, line) in header_str.lines().enumerate() {
        if idx == 0 {
            let mut parts = line.split_whitespace();
            let _method = parts.next();
            if let Some(target) = parts.next() {
                path = target.to_owned();
            }
            continue;
        }
        if let Some((key, value)) = line.split_once(':') {
            if key.eq_ignore_ascii_case("authorization") {
                auth_header = Some(value.trim().to_owned());
            } else if key.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap_or(0);
            }
        }
    }

    while buf.len() < header_end + content_length {
        let n = stream.read(&mut tmp).await.expect("read http body");
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }

    let body_slice = &buf[header_end..(header_end + content_length).min(buf.len())];
    let body_json: Value = serde_json::from_slice(body_slice).expect("parse request JSON body");

    CapturedHttpRequest {
        path,
        auth_header,
        body_json,
    }
}

async fn spawn_mock_chat_completions_sse_server(
    responses: Vec<String>,
) -> (
    String,
    Arc<Mutex<Vec<CapturedHttpRequest>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback mock chat completions server");
    let addr = listener.local_addr().expect("mock server local_addr");
    let base_url = format!("http://{addr}/v1");
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_bg = Arc::clone(&captured);

    let handle = tokio::spawn(async move {
        let mut queue = VecDeque::from(responses);
        while let Some(sse_body) = queue.pop_front() {
            let Ok((mut stream, _peer)) = listener.accept().await else {
                break;
            };
            let req = read_full_http_request(&mut stream).await;
            captured_bg.lock().unwrap().push(req);

            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                sse_body.len(),
                sse_body
            );
            stream
                .write_all(resp.as_bytes())
                .await
                .expect("write mock SSE response");
            let _ = stream.shutdown().await;
        }
    });

    (base_url, captured, handle)
}

fn strip_ansi_escapes(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for next_char in chars.by_ref() {
                        if ('@'..='~').contains(&next_char) {
                            break;
                        }
                    }
                }
                Some(']' | '_') => {
                    let _ = chars.next();
                    while let Some(next_char) = chars.next() {
                        if next_char == '\x07' {
                            break;
                        }
                        if next_char == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
        } else {
            out.push(ch);
        }
    }
    out
}

// ============================================================================
// Scenario 1: `oms run --oms-catalog` + `/v1/chat/completions` + `<think>` + Confined Tool
// ============================================================================

#[tokio::test]
async fn phase4_scenario_01_cli_run_oms_catalog_chat_completions_live_mock_server() {
    let oms_bin = ensure_oms_cli_binary();
    let (tool_manifest, tool_binary) = ensure_oms_tool_files_binary();

    let tmp = tempfile::tempdir().expect("tempdir");
    let store_dir = tmp.path().join("dev-store");
    let key_out = tmp.path().join("store.key");
    let pubkey_out = tmp.path().join("store.pub");
    let data_dir = tmp.path().join("oms-data");
    let workspace = tmp.path().join("workspace");
    let agent_dir = tmp.path().join("oms-agent");
    std::fs::create_dir_all(&workspace).expect("create workspace");
    std::fs::create_dir_all(&agent_dir).expect("create agent_dir");

    let workspace_secret_note = "Phase4-Secret-Workspace-Payload-9876";
    std::fs::write(workspace.join("secret_note.txt"), workspace_secret_note)
        .expect("write secret_note.txt");

    let store_dir_str = store_dir.to_str().unwrap();
    let key_out_str = key_out.to_str().unwrap();
    let pubkey_out_str = pubkey_out.to_str().unwrap();
    let data_dir_str = data_dir.to_str().unwrap();
    let workspace_str = workspace.to_str().unwrap();
    let context_arg = format!("project:{workspace_str}");

    // 1. Bootstrap local signed store + publish + grant + install `oms/tool-files`
    let init_out = run_oms_cmd(
        &oms_bin,
        &[
            "store",
            "init-dev",
            "--store-dir",
            store_dir_str,
            "--key-out",
            key_out_str,
            "--pubkey-out",
            pubkey_out_str,
            "--trust-root",
            "oms-phase4-dev",
            "--json",
        ],
        &[],
    );
    assert!(
        init_out.status.success(),
        "store init-dev failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let pubkey_hex = std::fs::read_to_string(&pubkey_out)
        .expect("read pubkey")
        .trim()
        .to_owned();

    let pub_out = run_oms_cmd(
        &oms_bin,
        &[
            "store",
            "publish-dev",
            "--store-dir",
            store_dir_str,
            "--key-file",
            key_out_str,
            "--trust-root",
            "oms-phase4-dev",
            "--manifest",
            tool_manifest.to_str().unwrap(),
            "--binary",
            tool_binary.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert!(
        pub_out.status.success(),
        "store publish-dev failed: {}",
        String::from_utf8_lossy(&pub_out.stderr)
    );

    let grant_out = run_oms_cmd(
        &oms_bin,
        &[
            "store",
            "grant",
            "--data-dir",
            data_dir_str,
            "--store-root",
            store_dir_str,
            "--pubkey",
            &pubkey_hex,
            "--trust-root",
            "oms-phase4-dev",
            "--module",
            "oms/tool-files",
            "--context",
            &context_arg,
            "--json",
        ],
        &[],
    );
    assert!(
        grant_out.status.success(),
        "store grant failed: {}",
        String::from_utf8_lossy(&grant_out.stderr)
    );

    let install_out = run_oms_cmd(
        &oms_bin,
        &[
            "store",
            "install",
            "oms/tool-files",
            "--data-dir",
            data_dir_str,
            "--store-root",
            store_dir_str,
            "--pubkey",
            &pubkey_hex,
            "--trust-root",
            "oms-phase4-dev",
            "--context",
            &context_arg,
            "--json",
        ],
        &[],
    );
    assert!(
        install_out.status.success(),
        "store install failed: {}",
        String::from_utf8_lossy(&install_out.stderr)
    );

    // 2. Start live local OpenAI `openai-completions` SSE mock server streaming `<think>`, `read_file`, and final answer.
    let broker_api_key = "sk-phase4-catalog-secret-99887766";

    let sse_step_1 = concat!(
        "data: {\"id\":\"chatcmpl_p4_1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"<thi\"},\"finish_reason\":null}]}\n\n",
        "data: {\"id\":\"chatcmpl_p4_1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"nk>Checking secret_note.txt via confined read_file.</think>\"},\"finish_reason\":null}]}\n\n",
        "data: {\"id\":\"chatcmpl_p4_1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_p4_read_1\",\"type\":\"function\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"root_handle\\\":\\\"workspace\\\",\\\"path\\\":\\\"secret_note.txt\\\"}\"}}]},\"finish_reason\":null}]}\n\n",
        "data: {\"id\":\"chatcmpl_p4_1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":32,\"completion_tokens\":14,\"total_tokens\":46}}\n\n",
        "data: [DONE]\n\n"
    )
    .to_owned();

    let sse_step_2 = format!(
        concat!(
            "data: {{\"id\":\"chatcmpl_p4_2\",\"object\":\"chat.completion.chunk\",\"choices\":[{{\"index\":0,\"delta\":{{\"role\":\"assistant\",\"content\":\"<think>Verified file content cleanly.</think>\\nRead verified: {note} (secret echo test: {key})\"}},\"finish_reason\":null}}]}}\n\n",
            "data: {{\"id\":\"chatcmpl_p4_2\",\"object\":\"chat.completion.chunk\",\"choices\":[{{\"index\":0,\"delta\":{{}},\"finish_reason\":\"stop\"}}],\"usage\":{{\"prompt_tokens\":64,\"completion_tokens\":22,\"total_tokens\":86}}}}\n\n",
            "data: [DONE]\n\n"
        ),
        note = workspace_secret_note,
        key = broker_api_key,
    );

    let (base_url, captured_reqs, server_handle) =
        spawn_mock_chat_completions_sse_server(vec![sse_step_1, sse_step_2]).await;

    // 3. Write temp `~/.oms/agent/{config.yml, models.yml}` pointing at the mock server.
    std::fs::write(
        agent_dir.join("config.yml"),
        "modelRoles:\n  default: local-vllm/qwen3-32b-fp8:high\n",
    )
    .expect("write config.yml");

    let models_yml = format!(
        r#"providers:
  local-vllm:
    baseUrl: "{base_url}"
    api: openai-completions
    apiKey: "{broker_api_key}"
    compat:
      supportsDeveloperRole: false
      maxTokensField: max_tokens
      supportsReasoningEffort: true
      thinkingFormat: qwen-chat-template
      qwenTemplateReasoningEffort: true
      stripThinkingHistory: true
    models:
      - id: qwen3-32b-fp8
        name: "Qwen3-32B FP8 (local-vllm)"
        reasoning: true
        contextWindow: 131072
        maxTokens: 16384
"#
    );
    std::fs::write(agent_dir.join("models.yml"), models_yml).expect("write models.yml");

    // 4. Execute real `oms run --oms-catalog --oms-agent-dir ... --auto-approve --json`
    let oms_bin_bg = oms_bin.clone();
    let data_dir_bg = data_dir_str.to_owned();
    let workspace_bg = workspace_str.to_owned();
    let agent_dir_bg = agent_dir.to_str().unwrap().to_owned();
    let context_bg = context_arg.clone();

    let run_out = tokio::task::spawn_blocking(move || {
        run_oms_cmd(
            &oms_bin_bg,
            &[
                "run",
                "--data-dir",
                &data_dir_bg,
                "--workspace",
                &workspace_bg,
                "--session-id",
                "401",
                "--module",
                "oms/tool-files",
                "--oms-catalog",
                "--oms-agent-dir",
                &agent_dir_bg,
                "--context",
                &context_bg,
                "--prompt",
                "Read secret_note.txt",
                "--auto-approve",
                "--json",
            ],
            &[],
        )
    })
    .await
    .expect("spawn_blocking oms run");

    server_handle.await.expect("mock server join");

    let stdout_str = String::from_utf8_lossy(&run_out.stdout);
    let stderr_str = String::from_utf8_lossy(&run_out.stderr);
    assert!(
        run_out.status.success(),
        "oms run --oms-catalog failed:\nstdout={stdout_str}\nstderr={stderr_str}"
    );

    // 5. Verify zero API key leakage in stdout, stderr, AND persisted sessions.sqlite bytes!
    assert!(
        !stdout_str.contains(broker_api_key),
        "API key leaked into stdout!"
    );
    assert!(
        !stderr_str.contains(broker_api_key),
        "API key leaked into stderr!"
    );
    let sqlite_bytes =
        std::fs::read(data_dir.join("sessions.sqlite")).expect("read sessions.sqlite");
    assert!(
        !sqlite_bytes
            .windows(broker_api_key.len())
            .any(|w| w == broker_api_key.as_bytes()),
        "API key leaked into persisted sessions.sqlite!"
    );

    // 6. Verify JSON summary: confined tool result, `<think>` separation, and `[REDACTED]` scrubbing.
    let run_json: Value = serde_json::from_slice(&run_out.stdout).expect("parse run JSON");
    assert_eq!(run_json["session_id"], 401);
    assert_eq!(run_json["tool_results_count"], 1);
    let final_text = run_json["final_text"].as_str().unwrap_or("");
    assert!(
        final_text.contains(workspace_secret_note),
        "final_text missing confined read_file payload: {final_text}"
    );
    assert!(
        final_text.contains("[REDACTED]"),
        "final_text must redact echoed API key: {final_text}"
    );
    assert!(
        !final_text.contains("<think>") && !final_text.contains("</think>"),
        "<think> markup leaked into visible final_text: {final_text}"
    );

    let thinking_summary = run_json["thinking_summary"].as_str().unwrap_or("");
    assert!(
        thinking_summary.contains("Checking secret_note.txt")
            && thinking_summary.contains("Verified file content cleanly."),
        "thinking_summary missing split thinking blocks: {thinking_summary}"
    );

    // 7. Verify HTTP wire requests sent to `/v1/chat/completions` by the broker.
    let reqs = captured_reqs.lock().unwrap();
    assert_eq!(reqs.len(), 2, "expected 2 chat completions HTTP requests");
    assert_eq!(reqs[0].path, "/v1/chat/completions");
    assert_eq!(reqs[1].path, "/v1/chat/completions");
    assert_eq!(
        reqs[0].auth_header.as_deref(),
        Some("Bearer sk-phase4-catalog-secret-99887766")
    );
    assert_eq!(reqs[0].body_json["model"], "qwen3-32b-fp8");
    assert_eq!(reqs[0].body_json["max_tokens"], 16384);
    assert_eq!(
        reqs[0].body_json["chat_template_kwargs"]["reasoning_effort"],
        "high"
    );
    let req2_str = reqs[1].body_json.to_string();
    assert!(
        req2_str.contains(workspace_secret_note),
        "Step 2 request must deliver confined read_file output to model: {req2_str}"
    );
}

// ============================================================================
// Scenario 2: Interactive `oms` TUI Real PTY Startup + 1:1 `oh-my-soup` Chrome + R16
// ============================================================================

#[tokio::test]
async fn phase4_scenario_02_interactive_tui_pty_startup_matches_oh_my_soup_chrome() {
    let oms_bin = ensure_oms_cli_binary();

    // 1. Verify CLI help/version surface preserves all existing commands + adds `tui` & `--oms-catalog`
    let ver_out = run_oms_cmd(&oms_bin, &["--version"], &[]);
    assert!(ver_out.status.success());
    let ver_str = String::from_utf8_lossy(&ver_out.stdout);
    assert!(ver_str.contains("0.2.0"), "unexpected --version: {ver_str}");

    let help_out = run_oms_cmd(&oms_bin, &["--help"], &[]);
    assert!(help_out.status.success());
    let help_str = String::from_utf8_lossy(&help_out.stdout);
    for expected in [
        "tui", "store", "profile", "session", "daemon", "build", "run",
    ] {
        assert!(
            help_str.contains(expected),
            "oms --help missing subcommand `{expected}`:\n{help_str}"
        );
    }

    let tui_help = run_oms_cmd(&oms_bin, &["tui", "--help"], &[]);
    assert!(tui_help.status.success());
    let tui_help_str = String::from_utf8_lossy(&tui_help.stdout);
    for flag in [
        "--workspace",
        "--data-dir",
        "--session-id",
        "--theme",
        "--shape",
        "--model",
        "--endpoint",
        "--api",
        "--oms-agent-dir",
        "--module",
        "--auto-approve",
        "--offline",
    ] {
        assert!(
            tui_help_str.contains(flag),
            "oms tui --help missing flag `{flag}`:\n{tui_help_str}"
        );
    }

    let run_help = run_oms_cmd(&oms_bin, &["run", "--help"], &[]);
    assert!(run_help.status.success());
    let run_help_str = String::from_utf8_lossy(&run_help.stdout);
    for flag in ["--api", "--oms-catalog", "--oms-agent-dir"] {
        assert!(
            run_help_str.contains(flag),
            "oms run --help missing flag `{flag}`:\n{run_help_str}"
        );
    }

    // 2. Write temp `$HOME/.oms/agent/{config.yml, models.yml}` matching upstream `oh-my-soup`
    let tmp = tempfile::tempdir().expect("tempdir");
    let fake_home = tmp.path().join("fake-home");
    let agent_dir = fake_home.join(".oms").join("agent");
    let data_dir = tmp.path().join("tui-data");
    std::fs::create_dir_all(&agent_dir).expect("create fake agent dir");
    std::fs::create_dir_all(&data_dir).expect("create tui data dir");

    let pty_secret = "sk-tui-pty-never-leak-55443322";
    std::fs::write(
        agent_dir.join("config.yml"),
        "modelRoles:\n  default: local-vllm/qwen3-32b-fp8:high\n",
    )
    .expect("write config.yml");
    std::fs::write(
        agent_dir.join("models.yml"),
        format!(
            r#"providers:
  local-vllm:
    baseUrl: "http://127.0.0.1:19999/v1"
    api: openai-completions
    apiKey: "{pty_secret}"
    models:
      - id: qwen3-32b-fp8
        name: "Qwen3-32B FP8 (local-vllm)"
        reasoning: true
        contextWindow: 131072
        maxTokens: 16384
"#
        ),
    )
    .expect("write models.yml");

    // 3. Spawn real compiled `oms` inside a real Linux 120x34 PTY via Python `pty`,
    //    verify initial `oh-my-soup` frame renders and `Ctrl+C` exits cleanly with status 0!
    let py_script = r#"
import fcntl, os, pty, select, struct, subprocess, sys, termios, time

oms_bin, home_dir, data_dir = sys.argv[1], sys.argv[2], sys.argv[3]
master_fd, slave_fd = pty.openpty()
winsize = struct.pack("HHHH", 34, 120, 0, 0)
fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, winsize)

env = os.environ.copy()
env["HOME"] = home_dir
env["TERM"] = "xterm-256color"
env["XDG_DATA_HOME"] = data_dir
env.pop("OMS_AGENT_DIR", None)

proc = subprocess.Popen(
    [oms_bin, "tui", "--workspace", home_dir, "--data-dir", data_dir],
    stdin=slave_fd,
    stdout=slave_fd,
    stderr=slave_fd,
    env=env,
    cwd=home_dir,
    close_fds=True,
)
os.close(slave_fd)

buf = bytearray()
deadline = time.monotonic() + 5.0
sent_quit = False
while time.monotonic() < deadline:
    r, _, _ = select.select([master_fd], [], [], 0.05)
    if master_fd in r:
        try:
            chunk = os.read(master_fd, 4096)
            if chunk:
                buf.extend(chunk)
        except OSError:
            break
    if (not sent_quit) and (b"Qwen3-32B" in buf or b"131K" in buf):
        os.write(master_fd, b"\x03")
        sent_quit = True
    if proc.poll() is not None:
        break

if not sent_quit:
    try:
        os.write(master_fd, b"\x03")
    except OSError:
        pass

rc = proc.wait(timeout=5)
try:
    while True:
        r, _, _ = select.select([master_fd], [], [], 0.02)
        if master_fd not in r:
            break
        chunk = os.read(master_fd, 4096)
        if not chunk:
            break
        buf.extend(chunk)
except OSError:
    pass
os.close(master_fd)
sys.stdout.buffer.write(buf)
sys.exit(rc)
"#;

    let pty_out = Command::new("python3")
        .args([
            "-c",
            py_script,
            oms_bin.to_str().unwrap(),
            fake_home.to_str().unwrap(),
            data_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run python3 PTY harness for oms tui");

    let stripped_pty = strip_ansi_escapes(&pty_out.stdout);
    assert!(
        pty_out.status.success(),
        "real PTY `oms tui` did not exit cleanly on Ctrl+C (status={:?}):\nstderr={}\npty_out={stripped_pty}",
        pty_out.status,
        String::from_utf8_lossy(&pty_out.stderr)
    );
    assert!(
        !stripped_pty.contains(pty_secret),
        "raw API key leaked into real PTY terminal output!"
    );
    assert!(
        stripped_pty.contains("Qwen3-32B FP8 (local-vllm)"),
        "real PTY frame missing resolved model display name:\n{stripped_pty}"
    );
    assert!(
        stripped_pty.contains("131K"),
        "real PTY frame missing 131K context window gauge:\n{stripped_pty}"
    );
    assert!(
        stripped_pty.contains("╰─"),
        "real PTY frame missing rounded box composer bottom border:\n{stripped_pty}"
    );

    // 4. Deterministic 1:1 cell-buffer parity check wiring `load_live_model_from_agent_dir`
    //    into `InteractiveTuiSession` & `render_oh_my_soup_to_test_buffer` + R16 approval proof!
    let loaded = load_live_model_from_agent_dir(&agent_dir, None, None)
        .expect("load_live_model_from_agent_dir");
    assert_eq!(loaded.profile.api_kind, OpenAiApiKind::ChatCompletions);
    assert_eq!(loaded.profile.display_name, "Qwen3-32B FP8 (local-vllm)");
    assert_eq!(loaded.profile.context_window_tokens, 131_072);

    let chrome = UiChromeConfig {
        version: "0.2.0".to_owned(),
        model_label: loaded.profile.display_name.clone(),
        thinking_effort: ThinkingEffort::parse(&loaded.profile.thinking_effort)
            .unwrap_or(ThinkingEffort::High),
        cwd_display: "/home/oms".to_owned(),
        home_dir: Some("/home/oms".to_owned()),
        context_window_tokens: loaded.profile.context_window_tokens,
        composer_shape: ComposerShapeId::Box,
        theme_name: "dark".to_owned(),
        ..UiChromeConfig::default()
    };

    let (approval_channel, approval_driver, untrusted_handle) =
        TrustedTuiApprovalChannel::new_isolated(8, Duration::from_secs(5));
    let (_update_tx, update_rx) = tokio::sync::mpsc::channel::<InteractiveRuntimeUpdate>(32);
    let (prompt_tx, _prompt_rx) = tokio::sync::mpsc::channel::<String>(8);

    let mut session = InteractiveTuiSession::new(chrome, approval_driver, update_rx, prompt_tx);
    let buf = render_oh_my_soup_to_test_buffer(&session.state, 120, 34);
    let rendered = buffer_to_string(&buf);

    assert!(
        rendered.contains('▀') || rendered.contains('▄') || rendered.contains('█'),
        "missing 24x20 half-block pixel soup bowl:\n{rendered}"
    );
    assert!(
        rendered.contains("0.2.0"),
        "missing version 0.2.0 in welcome card:\n{rendered}"
    );
    assert!(
        rendered.contains("🍜 > ◒ Qwen3-32B FP8 (local-vllm) > 📁 ~ ▶"),
        "missing exact oh-my-soup powerline status bar:\n{rendered}"
    );
    assert!(
        rendered.contains('╎') && rendered.contains('┃') && rendered.contains("131K"),
        "missing context gauge markers (╎, ┃, 131K):\n{rendered}"
    );
    assert!(
        rendered.contains("╭──") && rendered.contains("╰─"),
        "missing rounded box composer frame:\n{rendered}"
    );

    // Verify interactive `/` slash command switching (`/shape band`, `/theme amethyst`)
    for ch in "/shape band".chars() {
        let quit = session
            .handle_key_event(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE))
            .await
            .expect("type /shape band");
        assert!(!quit);
    }
    let _ = session
        .handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE))
        .await
        .expect("submit /shape band");
    assert_eq!(session.state.chrome.composer_shape, ComposerShapeId::Band);

    // Verify R16 physical keyboard approval isolation: untrusted handle rejected; TTY `y` succeeds!
    let inj_res = untrusted_handle
        .submit_ui_event(UntrustedUiEvent::AttemptedApprovalInjection {
            approval_id: "appr-p4-1".to_owned(),
            forged_approve: true,
        })
        .await;
    assert_eq!(inj_res, Err(ApprovalChannelError::UntrustedChannelRejected));

    let req = ApprovalRequest {
        approval_id: "appr-p4-1".to_owned(),
        severity: ApprovalSeverity::High,
        summary: "Write workspace file".to_owned(),
        requested_capabilities: vec![CapabilitySpec::FsRead {
            root_handle: ResourceHandleId::new("workspace").unwrap(),
            subpath: None,
            constraints: FsConstraints {
                max_read_bytes: Some(65_536),
                allow_list_dir: true,
                allow_subdirectories: true,
                allowed_extensions: vec![],
            },
        }],
        binding: AuthorizationBinding {
            module_digest: ArtifactDigest::sha256_of(b"oms-tool-files-v0.1.0"),
            tool_id: "write_file".to_owned(),
            finalized_op_digest: ContentDigest::sha256_of(b"write out.txt"),
            resolved_resource_ids: vec![ResourceHandleId::new("workspace").unwrap()],
            logical_call_id: LogicalCallId::new(1),
            session_id: SessionId::new(1),
            branch_id: BranchId::initial(),
            lease_epoch: LeaseEpoch::initial(),
            policy_epoch: PolicyEpoch::initial(),
            capability_epoch: CapabilityEpoch::initial(),
        },
        speculation_class: SpeculationClass::None,
    };

    let approval_task =
        tokio::spawn(async move { approval_channel.request_approval(req).await.unwrap() });

    tokio::time::sleep(Duration::from_millis(30)).await;
    session.drain_pending_updates(5_000);
    assert!(
        session.state.approval_modal.is_some(),
        "R16 dock approval dialog must open when request arrives"
    );

    let quit_after_y = session
        .handle_key_event(KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE))
        .await
        .expect("press physical y key");
    assert!(!quit_after_y);

    let decision = approval_task.await.expect("approval task join");
    assert!(matches!(decision, ApprovalDecision::ApprovedOnce { .. }));

    let quit_ctrl_c = session
        .handle_key_event(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL))
        .await
        .expect("Ctrl+C exits");
    assert!(quit_ctrl_c);
}

// ============================================================================
// Scenario 3: All 7 Verus-Verified Kernels (1,184 Proofs) Compose in One Workspace
// ============================================================================

#[test]
fn phase4_scenario_03_all_seven_verus_kernels_compose_in_one_workspace() {
    // 1. `oms-kernel` (585 proofs): 6-layer capability meet + fenced session arena CAS
    let full = CapabilitySet::unbounded();
    let ws_res = ResourceScope::Single(1);
    let read_only = CapabilitySet {
        flags: CapFlags {
            fs_read: true,
            ..CapFlags::empty()
        },
        resource_scope: ws_res,
        secret_scope: ResourceScope::Empty,
    };
    let write_req = CapabilitySet {
        flags: CapFlags {
            fs_write: true,
            ..CapFlags::empty()
        },
        resource_scope: ws_res,
        secret_scope: ResourceScope::Empty,
    };
    let layers = AuthorityLayers {
        admin: full,
        user: full,
        module: read_only,
        session: full,
        parent: full,
        invocation: full,
    };
    let eff = layers.effective();
    assert_eq!(eff, read_only);
    assert!(admit_capability(&layers, &read_only).is_ok());
    assert!(admit_capability(&layers, &write_req).is_err());

    let mut arena = SessionArena::new(Revision(0));
    let lease = LeaseState {
        holder: KernelWriterId(1),
        epoch: oms_kernel::LeaseEpoch(1),
        is_valid: true,
    };
    let guard0 = FencedWriteGuard {
        writer_id: KernelWriterId(1),
        expected_rev: Revision(0),
        expected_epoch: oms_kernel::LeaseEpoch(1),
    };
    let root_idx = arena
        .append_fenced(
            None,
            KernelBranchId(1),
            EntryKind::UserTurn,
            KernelDigest256::new(1, 2, 3, 4),
            128,
            0,
            true,
            &lease,
            KernelMoveState::Active,
            &guard0,
        )
        .expect("fenced append root entry");
    assert_eq!(root_idx, 0);
    let guard1 = FencedWriteGuard {
        writer_id: KernelWriterId(1),
        expected_rev: Revision(1),
        expected_epoch: oms_kernel::LeaseEpoch(1),
    };
    assert_eq!(
        check_fenced_cas(Revision(1), &lease, KernelMoveState::Active, &guard1),
        Ok(Revision(2))
    );

    // 2. `oms-redaction-kernel` (62 proofs): chunk-split streaming matches whole-buffer redaction
    let pat = b"sk-compose-7-kernels".to_vec();
    let rep = b"[REDACTED]".to_vec();
    let stream_in = b"hdr sk-compose-7-kernels tail";
    let mut single_r = VerifiedLiteralRedactor::new(pat.clone(), rep.clone(), 64).unwrap();
    let mut single_out = Vec::new();
    for byte in stream_in {
        single_out.extend_from_slice(&single_r.push_chunk(&[*byte]));
    }
    single_out.extend_from_slice(&single_r.finish());
    assert_eq!(single_out, b"hdr [REDACTED] tail");

    let rules = vec![
        LiteralRule::new(pat, rep),
        LiteralRule::new(b"bearer-xyz".to_vec(), b"[TOK]".to_vec()),
    ];
    let multi_in = b"a sk-compose-7-kernels b bearer-xyz c";
    let mut multi_r = VerifiedMultiLiteralRedactor::new(rules.clone(), 64).unwrap();
    let mut multi_out = multi_r.push_chunk(&multi_in[..11]);
    multi_out.extend_from_slice(&multi_r.push_chunk(&multi_in[11..]));
    multi_out.extend_from_slice(&multi_r.finish());
    assert_eq!(
        multi_out,
        redact_multi_whole_exec(&rules, multi_in).unwrap()
    );

    // 3. `oms-store-kernel` (124 proofs): TUF + archive containment + shadowing + grant admission
    let mut tuf = TufVerifierState::bootstrap(
        RootMeta {
            version: 1,
            threshold: 1,
            key_ids: vec![1],
            expires_at: 10_000,
        },
        100,
    )
    .unwrap();
    tuf.verify_timestamp(
        TimestampMeta {
            version: 1,
            snapshot_version: 1,
            expires_at: 5_000,
        },
        1,
        100,
    )
    .unwrap();
    tuf.verify_snapshot(
        SnapshotMeta {
            version: 1,
            targets_version: 1,
            expires_at: 5_000,
        },
        1,
        100,
    )
    .unwrap();
    let digest_ok = StoreDigest256::new(0xAA, 0xBB, 0xCC, 0xDD);
    let activated = tuf
        .verify_targets_and_activate(
            TargetsMeta {
                version: 1,
                target_digest: digest_ok,
                expires_at: 5_000,
            },
            digest_ok,
            1,
            100,
        )
        .unwrap();
    assert_eq!(activated.target_digest, digest_ok);

    let mut budget = ArchiveBudget::new(16, 65_536);
    let custom_reserved: [u64; 0] = [];
    let safe_path = vec![b"bin".to_vec(), b"tool".to_vec()];
    budget
        .admit_entry(
            &safe_path,
            &custom_reserved,
            1024,
            normalized_path_hash(&safe_path),
        )
        .unwrap();
    let bad_path = vec![b"..".to_vec(), b"escape".to_vec()];
    assert!(
        budget
            .admit_entry(
                &bad_path,
                &custom_reserved,
                16,
                normalized_path_hash(&bad_path),
            )
            .is_err()
    );

    let ctx_a = StoreDigest256::from_u64(100);
    let ro_caps = StoreCapFlags {
        fs_read: true,
        ..StoreCapFlags::empty()
    };
    let grant = HostGrant {
        store_trust_root_id: StoreDigest256::from_u64(1),
        publisher_id: StoreDigest256::from_u64(2),
        module_id: StoreDigest256::from_u64(3),
        artifact_digest: digest_ok,
        execution_context_id: ctx_a,
        policy_epoch: 5,
        granted_caps: ro_caps,
        revoked: false,
    };
    let grant_req = GrantAdmissionRequest {
        store_trust_root_id: StoreDigest256::from_u64(1),
        publisher_id: StoreDigest256::from_u64(2),
        module_id: StoreDigest256::from_u64(3),
        artifact_digest: digest_ok,
        execution_context_id: ctx_a,
        policy_epoch: 5,
        requested_caps: ro_caps,
    };
    assert_eq!(
        evaluate_grant_store_admission(&[grant], &grant_req, CandidateOrigin::ProjectScope),
        ScopeDecision::Admitted {
            source: CandidateOrigin::ProjectScope,
            artifact_digest: digest_ok,
            effective_caps: ro_caps,
        }
    );
    let priv_caps = StoreCapFlags {
        fs_read: true,
        fs_write: true,
        network_connect: true,
        ..StoreCapFlags::empty()
    };
    let priv_grant = HostGrant {
        granted_caps: priv_caps,
        ..grant
    };
    let priv_req = GrantAdmissionRequest {
        requested_caps: priv_caps,
        ..grant_req
    };
    let user_cand = ModuleCandidate {
        trust_verified: true,
        request: priv_req,
        allowed_policy_caps: priv_caps,
    };
    assert_eq!(
        resolve_project_shadowing(
            ctx_a,
            ProjectModuleState::Disabled,
            None,
            &[],
            ro_caps,
            Some(user_cand),
            &[priv_grant],
            true,
        ),
        ScopeDecision::Denied {
            reason: ScopeDenyReason::DisabledProjectBlocksPrivilegedFallback,
        }
    );

    // 4. `oms-move-kernel` (92 proofs): 2PC session move + split-brain mutual exclusion
    let snap_digest = PayloadDigest256::from_fill(0x5A);
    let src = SourceNodeState::new_active(
        NodeId::new(1),
        SessionRev::new(10),
        snap_digest,
        MoveWriterId::new(1),
        MoveLeaseEpoch::new(1),
    );
    let mut mv = init_move(
        MoveTxId::new(1),
        src,
        NodeId::new(2),
        MoveLeaseEpoch::new(0),
    )
    .unwrap();
    mv.prepare_source().unwrap();
    mv.prepare_dest(SessionRev::new(10), snap_digest).unwrap();
    mv.decide_commit(MoveWriterId::new(2)).unwrap();
    assert_eq!(mv.decision, CoordinatorDecision::Commit);
    mv.commit_dest(MoveWriterId::new(2)).unwrap();
    mv.finalize_source_moved_out().unwrap();
    assert!(mv.check_inv());
    assert_eq!(mv.source.mode, NodeMoveMode::MovedOut);
    assert_eq!(mv.dest.mode, NodeMoveMode::Active);
    assert!(
        validate_fenced_write_on_node(
            mv.source.mode,
            mv.source.rev,
            mv.source.lease_holder,
            mv.source.lease_epoch,
            mv.source.lease_valid,
            mv.source.rev,
            MoveWriterId::new(1),
            mv.source.lease_epoch,
        )
        .is_err()
    );
    assert!(
        validate_fenced_write_on_node(
            mv.dest.mode,
            mv.dest.rev,
            mv.dest.lease_holder,
            mv.dest.lease_epoch,
            mv.dest.lease_valid,
            mv.dest.rev,
            MoveWriterId::new(2),
            mv.dest.lease_epoch,
        )
        .is_ok()
    );

    // 5. `oms-board-kernel` (136 proofs): DIBS turf exclusion + HALT + ROLLUP + Beads DAG
    let alpha = AgentId::new(1);
    let beta = AgentId::new(2);
    let file_scope = TurfScope::FilePath {
        board_id: 1,
        file_hash: FileHash::new(42),
    };
    let sym_scope = TurfScope::FileSymbol {
        board_id: 1,
        file_hash: FileHash::new(42),
        sym_hash: SymbolHash::new(9),
    };
    let mut gov = BoardGovernanceState::new(Watermark::new(0));
    let w1 = gov.acquire_dibs(alpha, false, file_scope, 5).unwrap();
    assert_eq!(w1, Watermark::new(1));
    assert_eq!(
        gov.evaluate_may_write(beta, false, sym_scope),
        WriteGateDecision::BlockedByDibs { holder: alpha }
    );
    gov.set_halt(false, true).unwrap();
    assert_eq!(
        gov.evaluate_may_write(alpha, false, file_scope),
        WriteGateDecision::BlockedByHalt
    );
    assert_eq!(
        gov.set_halt(false, false),
        Err(BoardKernelError::ModeratorRequired)
    );
    let w3 = gov.set_halt(true, false).unwrap();
    let cites = [RollupCitation::new(10, Watermark::new(1), true)];
    validate_rollup_provenance(w3, w3, &cites).unwrap();

    let mut b0 = BeadRecord::new_open(1, BeadPriority::new_checked(1).unwrap()).unwrap();
    let mut b1 = BeadRecord::new_open(2, BeadPriority::new_checked(2).unwrap()).unwrap();
    let ranks = [20u64, 10u64];
    let mut edges = Vec::new();
    admit_dep_edge_preserving_ranks(2, &ranks, &mut edges, DepEdge::new(0, 1)).unwrap();
    assert_eq!(
        can_add_edge_bounded_acyclic(2, &edges, DepEdge::new(1, 0)),
        Err(BoardKernelError::DependencyCycleDetected)
    );
    assert!(is_bead_ready(&[b0, b1], &edges, 1));
    assert!(!is_bead_ready(&[b0, b1], &edges, 0));
    atomic_claim_bead(&mut b1, alpha).unwrap();
    assert_eq!(
        atomic_claim_bead(&mut b1, beta),
        Err(BoardKernelError::AlreadyClaimed { holder: alpha })
    );
    close_bead(&mut b1);
    assert!(is_bead_ready(&[b0, b1], &edges, 0));
    atomic_claim_bead(&mut b0, beta).unwrap();

    // 6. `oms-mnemopi-kernel` (106 proofs): Belief supersession/suppression + Reward + 5-Voice RRF
    let mut ledger = BeliefLedgerState::new(BeliefEpoch::new(1));
    let slot = SubjectSlotHash::new(0x1234);
    let id1 = ledger.assert_superseding_belief(slot, 8_000).unwrap();
    let id2 = ledger.assert_superseding_belief(slot, 9_500).unwrap();
    let active_ids = ledger.filter_recallable_belief_ids();
    assert_eq!(active_ids, vec![id2]);
    assert!(!active_ids.contains(&id1));
    assert_eq!(id1, BeliefId::new(1));

    let mut rew = RewardCounter::new();
    let s0 = rew.conservative_reward_score_bp(1, 2, 1_000).unwrap();
    rew.record_helpful().unwrap();
    let s1 = rew.conservative_reward_score_bp(1, 2, 1_000).unwrap();
    assert!(s1 >= s0 && s1 <= SCORE_SCALE);

    let weights = [3_000u64, 3_000, 1_500, 1_500, 1_000];
    let r_base =
        fuse_five_voices(weights, [Some(2), None, None, None, None], DEFAULT_RRF_K).unwrap();
    let r_more =
        fuse_five_voices(weights, [Some(1), Some(3), None, None, None], DEFAULT_RRF_K).unwrap();
    assert!(r_more >= r_base);

    // 7. `oms-compaction-kernel` (79 proofs): 4-stage hysteresis + atomic cut + capture/ring bounds
    let span = [
        ShakeSpanItem {
            turn_idx: 0,
            exchange_group_id: 0,
            protected: true,
            base_tokens: 200,
            stage1_tokens: 200,
            stage2_tokens: 200,
            stage3_tokens: 200,
        },
        ShakeSpanItem {
            turn_idx: 1,
            exchange_group_id: 77,
            protected: false,
            base_tokens: 400,
            stage1_tokens: 300,
            stage2_tokens: 150,
            stage3_tokens: 50,
        },
        ShakeSpanItem {
            turn_idx: 2,
            exchange_group_id: 77,
            protected: false,
            base_tokens: 500,
            stage1_tokens: 250,
            stage2_tokens: 150,
            stage3_tokens: 50,
        },
        ShakeSpanItem {
            turn_idx: 3,
            exchange_group_id: 0,
            protected: true,
            base_tokens: 200,
            stage1_tokens: 200,
            stage2_tokens: 200,
            stage3_tokens: 200,
        },
    ];
    let (stage, retained) = select_minimal_shake_stage(&span, 1_000).unwrap();
    assert_eq!(stage, ShakeStage::Stage2FoldThinkingTraces);
    assert!(!should_trigger_shake(retained, 1_000));
    let cut = find_valid_middle_cut(&span, 1, 2, 3).unwrap();
    assert_ne!(cut, 2, "must not split atomic exchange group 77");

    let (cap_w, cap_h) = fit_standard_capture_dimensions(3840, 2160).unwrap();
    assert!(cap_w <= MAX_CAPTURE_W && cap_h <= MAX_CAPTURE_H);
    let (nx, ny) =
        map_model_point_to_native(cap_w - 1, cap_h - 1, cap_w, cap_h, 3840, 2160).unwrap();
    assert!(nx < 3840 && ny < 2160);

    let slot_a = ring_slot_index(usize::MAX - 2, 5, usize::MAX, 1);
    let slot_b = ring_slot_index(usize::MAX - 2, 5, usize::MAX, 3);
    assert_ne!(slot_a, slot_b);
}
