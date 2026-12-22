//! Master Phase 2 End-to-End Acceptance Suite for OMS v2 (`oms-next`),
//! verifying RFC-0001 v5 §7 Phase 2 integration across all 15 repositories.
//!
//! # Test Matrix
//! 1. `phase2_01_tuf_remote_http_install_and_rollback_defense_cli`
//! 2. `phase2_02_wasm_confined_component_in_session_coordinator`
//! 3. `phase2_03_anthropic_and_google_with_mnemopi_and_observational_ws`
//! 4. `phase2_04_mcp_bridge_shell_and_middleware_modes_compaction`
//! 5. `phase2_05_tui_tsp_acp_daemon_and_jsonl_v3_v4_cli_roundtrip`

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::let_underscore_must_use,
    reason = "test code"
)]

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex, OnceLock, RwLock},
    time::{Duration, Instant},
};

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use oms_confinement::ConfinementPolicy;
use oms_contracts::{
    ApprovalSeverity, AuthorizationDomain, BlobRef, BranchId, CapabilitySpec, ContentBlock,
    DeliveryState, EngineId, ExecutionContextScope, ExecutionOwner, InjectionReceipt, LeaseEpoch,
    LogicalCallId, MessageRole, MountMode, ProjectionConstraints, PromptRegion,
    ProviderAccountAffinity, ProviderCallId, ProviderEvent, ProviderFinishReason,
    ProviderRequestPlan, ProviderTurnResult, ResourceHandleId, SchedulingClass, SecretHandleId,
    SessionId, SpeculationClass, TokenUsage, ToolCallSpec, ToolDescriptor, ToolInvocation,
    ToolOutcome, ToolOutput, TrustClass,
};
use oms_daemon::{DaemonClient, DaemonServer, DaemonServices, LeaseHolder, StoredCredentialInput};
use oms_frontend_acp::{
    ACP_PROTOCOL_VERSION, AcpServer, InMemoryAcpBackend, JsonRpcId, JsonRpcRequest, JsonRpcResponse,
};
use oms_frontend_tui::{
    ApprovalChannelError, ApprovalChoice, SurfaceRegion, TrustedTuiApprovalChannel, TuiAppState,
    UntrustedUiEvent, buffer_to_string, decode_tsp_frame, encode_tsp_frame, render_to_test_buffer,
};
use oms_kernel::{CapFlags, CapabilitySet, ResourceScope};
use oms_memory_mnemopi::{MnemopiMemorySystem, NewEpisodeInput, scope_key};
use oms_middleware_core::{
    AgentMode, MAX_FRAMES_DEFAULT, ModeGateMiddleware, ProviderFamily, ShakeCompaction,
    ShakeRequest, SnapShape, SnapcompactPlanner, fits_hysteresis_budget,
};
use oms_observer_observational::{
    ClientFrame, ItemKind, ObservationalObserver, ObserverConfig, PROTOCOL_VERSION, ServerFrame,
};
use oms_provider_anthropic::{
    AnthropicMessagesConfig, AnthropicMessagesProvider, AnthropicThinkingConfig,
    ContributionResolver as AnthropicContributionResolver, EpochProvider as AnthropicEpochProvider,
    EpochSnapshot as AnthropicEpochSnapshot,
};
use oms_provider_google::{
    ContributionResolver as GoogleContributionResolver, EpochProvider as GoogleEpochProvider,
    EpochSnapshot as GoogleEpochSnapshot, GoogleGeminiConfig, GoogleGeminiProvider,
    GoogleThinkingConfig,
};
use oms_runtime::{
    AutoApproveTrustedChannel, ContributionBlobLoader, InMemoryBlobLoader, SessionCoordinator,
    SessionCoordinatorConfig, ToolBackend, ToolHost, ToolRegistry, WasmComponentConfig,
};
use oms_sdk::{Middleware, Provider, SdkError, SessionStore, Tool, ToolExecutionContext};
use oms_security_runtime::{
    BrokerSecretEntry, BrokeredRoot, ConfinedFsCapBroker, LiveEpochFence,
    ScopedHttpCredentialBroker,
};
use oms_storage_sqlite::{SqliteSessionStore, V3ImportReport, format_v3_title_slot};
use oms_tool_mcp_bridge::{
    McpBridgedTool, McpClientConfig, McpError, McpServerPrincipal, McpTransportClient,
    StdioMcpClient,
};
use oms_tool_shell::{ShellRisk, ShellTool, ShellToolConfig, analyze_shell_command};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    sync::{mpsc, watch},
};
use tokio_tungstenite::tungstenite::Message as WsMessage;

// ============================================================================
// Shared Workspace & Subprocess Helpers
// ============================================================================

fn workspace_root_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .expect("workspace parent root")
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

fn ensure_mock_mcp_server_binary() -> PathBuf {
    let repo_dir = workspace_root_dir().join("oms-tool-mcp-bridge");
    let bin_path = repo_dir
        .join("target")
        .join("debug")
        .join("oms_mock_mcp_server");
    if !bin_path.exists() {
        let status = Command::new("cargo")
            .args([
                "build",
                "--manifest-path",
                repo_dir.join("Cargo.toml").to_str().unwrap(),
                "--bin",
                "oms_mock_mcp_server",
            ])
            .status()
            .expect("build oms_mock_mcp_server");
        assert!(status.success(), "oms_mock_mcp_server build failed");
    }
    bin_path
}

static WASM_GUEST_BYTES: OnceLock<Vec<u8>> = OnceLock::new();

fn compiled_wasm_guest_component_bytes() -> &'static [u8] {
    WASM_GUEST_BYTES
        .get_or_init(|| {
            let wasm_host_dir = workspace_root_dir()
                .join("oms-engine")
                .join("crates")
                .join("oms-wasm-host");
            let guest_manifest = wasm_host_dir.join("tests/guest-tool/Cargo.toml");
            let guest_target_dir = wasm_host_dir.join("target/guest-tool-e2e");

            let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
            let output = Command::new(cargo)
                .arg("build")
                .arg("--release")
                .arg("--manifest-path")
                .arg(&guest_manifest)
                .arg("--target")
                .arg("wasm32-wasip2")
                .arg("--target-dir")
                .arg(&guest_target_dir)
                .env_remove("RUSTFLAGS")
                .env_remove("CARGO_ENCODED_RUSTFLAGS")
                .output()
                .expect("failed to execute cargo build for wasm32-wasip2 guest component");

            assert!(
                output.status.success(),
                "failed to compile wasm32-wasip2 guest:\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );

            let wasm_path = guest_target_dir.join("wasm32-wasip2/release/oms_wasm_guest_tool.wasm");
            std::fs::read(&wasm_path).expect("read compiled oms_wasm_guest_tool.wasm")
        })
        .as_slice()
}

fn run_oms_cmd(oms_bin: &Path, args: &[&str]) -> std::process::Output {
    Command::new(oms_bin)
        .args(args)
        .output()
        .expect("failed to execute oms binary")
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).expect("create_dir_all");
    for entry in std::fs::read_dir(src).expect("read_dir") {
        let entry = entry.expect("dir entry");
        let ty = entry.file_type().expect("file_type");
        let dst_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &dst_path);
        } else {
            std::fs::copy(entry.path(), &dst_path).expect("copy file");
        }
    }
}

/// Minimal loopback static file HTTP server serving a TUF repository directory.
async fn spawn_static_tuf_http_server(
    serving_root: Arc<RwLock<PathBuf>>,
) -> (String, watch::Sender<bool>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback TUF HTTP server");
    let addr = listener.local_addr().expect("local_addr");
    let base_url = format!("http://{addr}/");
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let handle = tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                res = listener.accept() => res,
            };
            let Ok((mut socket, _)) = accepted else {
                break;
            };
            let root_snapshot = serving_root.read().unwrap().clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 2048];
                loop {
                    let n = socket.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if find_subslice(&buf, b"\r\n\r\n").is_some() {
                        break;
                    }
                }
                let req_str = String::from_utf8_lossy(&buf);
                let first_line = req_str.lines().next().unwrap_or("");
                let raw_path = first_line
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/")
                    .trim_start_matches('/');
                let clean_rel = raw_path.split('?').next().unwrap_or("");

                let candidate = root_snapshot.join(clean_rel);
                if !clean_rel.contains("..") && candidate.is_file() {
                    if let Ok(bytes) = std::fs::read(&candidate) {
                        let content_type = if clean_rel
                            .rsplit_once('.')
                            .is_some_and(|(_, extension)| extension == "json")
                        {
                            "application/json"
                        } else {
                            "application/octet-stream"
                        };
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            bytes.len()
                        );
                        let _ = socket.write_all(header.as_bytes()).await;
                        let _ = socket.write_all(&bytes).await;
                        let _ = socket.shutdown().await;
                        return;
                    }
                }

                let not_found = b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found";
                let _ = socket.write_all(not_found).await;
                let _ = socket.shutdown().await;
            });
        }
    });

    (base_url, shutdown_tx, handle)
}

#[derive(Debug, Clone)]
struct CapturedProviderRequest {
    path_and_query: String,
    headers: BTreeMap<String, String>,
    body_text: String,
    body_json: Value,
}

async fn spawn_mock_sse_provider_server(
    sse_responses: Vec<String>,
) -> (
    String,
    Arc<Mutex<Vec<CapturedProviderRequest>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback SSE server");
    let addr = listener.local_addr().expect("local_addr");
    let base_origin = format!("http://{addr}");
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_ref = Arc::clone(&captured);

    let handle = tokio::spawn(async move {
        let mut queue: VecDeque<String> = sse_responses.into();
        while let Some(sse_body) = queue.pop_front() {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let header_end;
            let content_len: usize;
            loop {
                let n = socket.read(&mut tmp).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
                    header_end = pos + 4;
                    let header_str = String::from_utf8_lossy(&buf[..pos]);
                    content_len = header_str
                        .lines()
                        .find_map(|line| {
                            let (key, value) = line.split_once(':')?;
                            if key.eq_ignore_ascii_case("content-length") {
                                value.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    break;
                }
            }
            while buf.len() < header_end + content_len {
                let n = socket.read(&mut tmp).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }

            let header_str = String::from_utf8_lossy(&buf[..header_end - 4]);
            let mut lines = header_str.lines();
            let request_line = lines.next().unwrap_or("");
            let path_and_query = request_line
                .split_whitespace()
                .nth(1)
                .unwrap_or("/")
                .to_owned();
            let mut headers = BTreeMap::new();
            for line in lines {
                if let Some((key, value)) = line.split_once(':') {
                    headers.insert(key.trim().to_ascii_lowercase(), value.trim().to_owned());
                }
            }

            let body_bytes = &buf[header_end..header_end + content_len];
            let body_text = String::from_utf8_lossy(body_bytes).into_owned();
            let body_json: Value = serde_json::from_slice(body_bytes).unwrap_or(Value::Null);
            captured_ref.lock().unwrap().push(CapturedProviderRequest {
                path_and_query,
                headers,
                body_text,
                body_json,
            });

            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                sse_body.len(),
                sse_body
            );
            let _ = socket.write_all(resp.as_bytes()).await;
            let _ = socket.shutdown().await;
        }
    });

    (base_origin, captured, handle)
}

struct ScriptedProvider {
    turns: Mutex<VecDeque<ProviderTurnResult>>,
}

impl ScriptedProvider {
    fn new(turns: Vec<ProviderTurnResult>) -> Self {
        Self {
            turns: Mutex::new(turns.into()),
        }
    }
}

#[async_trait]
impl Provider for ScriptedProvider {
    fn provider_id(&self) -> &'static str {
        "phase2-scripted-provider"
    }

    async fn projection_constraints(
        &self,
        _plan: &ProviderRequestPlan,
    ) -> Result<ProjectionConstraints, SdkError> {
        Ok(ProjectionConstraints::default())
    }

    async fn stream_turn(
        &self,
        _plan: ProviderRequestPlan,
        event_tx: mpsc::Sender<ProviderEvent>,
    ) -> Result<ProviderTurnResult, SdkError> {
        let turn = self
            .turns
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| SdkError::Internal("scripted turns exhausted".to_owned()))?;
        let _ = event_tx
            .send(ProviderEvent::RequestAcknowledged {
                response_id: turn.response_id.clone(),
                acknowledged_at_unix_ms: 1_750_000_000_000,
            })
            .await;
        for block in &turn.assistant_content {
            if let ContentBlock::Text { text } = block {
                let _ = event_tx
                    .send(ProviderEvent::TextDelta {
                        delta: text.clone(),
                    })
                    .await;
            }
        }
        for tc in &turn.tool_calls {
            let _ = event_tx
                .send(ProviderEvent::ToolCallProposed(tc.clone()))
                .await;
        }
        Ok(turn)
    }
}

fn make_tool_call_turn(resp_id: &str, calls: Vec<ToolCallSpec>) -> ProviderTurnResult {
    ProviderTurnResult {
        response_id: Some(resp_id.to_owned()),
        assistant_content: Vec::new(),
        tool_calls: calls,
        finish_reason: ProviderFinishReason::ToolCalls,
        continuation: None,
        replay_attachments: Vec::new(),
        usage: TokenUsage {
            input_tokens: 16,
            output_tokens: 8,
            cached_input_tokens: 0,
            reasoning_tokens: 0,
        },
    }
}

fn make_text_turn(resp_id: &str, text: &str) -> ProviderTurnResult {
    ProviderTurnResult {
        response_id: Some(resp_id.to_owned()),
        assistant_content: vec![ContentBlock::Text {
            text: text.to_owned(),
        }],
        tool_calls: Vec::new(),
        finish_reason: ProviderFinishReason::Stop,
        continuation: None,
        replay_attachments: Vec::new(),
        usage: TokenUsage {
            input_tokens: 20,
            output_tokens: 10,
            cached_input_tokens: 0,
            reasoning_tokens: 0,
        },
    }
}

// ============================================================================
// SCENARIO 1: TUF Remote HTTP Install, Offline Verify & Rollback Defense via CLI
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn phase2_01_tuf_remote_http_install_and_rollback_defense_cli() {
    let oms_bin = ensure_oms_cli_binary();
    let (tool_files_manifest, tool_files_bin) = ensure_oms_tool_files_binary();

    let tmp = tempfile::tempdir().expect("tempdir");
    let tuf_repo_live = tmp.path().join("tuf-repo-live");
    let tuf_repo_v1_backup = tmp.path().join("tuf-repo-v1-backup");
    let keys_dir = tmp.path().join("tuf-keys");
    let data_dir = tmp.path().join("oms-data");
    let workspace = tmp.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();

    let secret_key_path = keys_dir.join("root.secret");
    let pub_key_path = keys_dir.join("root.pub");
    let bootstrap_root_path = keys_dir.join("1.root.json");
    let context_arg = format!("project:{}", workspace.display());

    // 1. Publish TUF metadata v1 (`1.root.json`, `targets.json` v1, `snapshot.json` v1, `timestamp.json` v1).
    let pub_v1 = run_oms_cmd(
        &oms_bin,
        &[
            "store",
            "publish-tuf",
            "--repo-dir",
            tuf_repo_live.to_str().unwrap(),
            "--trust-root",
            "oms-tuf-phase2",
            "--key-out",
            secret_key_path.to_str().unwrap(),
            "--pubkey-out",
            pub_key_path.to_str().unwrap(),
            "--bootstrap-out",
            bootstrap_root_path.to_str().unwrap(),
            "--manifest",
            tool_files_manifest.to_str().unwrap(),
            "--binary",
            tool_files_bin.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        pub_v1.status.success(),
        "publish-tuf v1 failed: {}",
        String::from_utf8_lossy(&pub_v1.stderr)
    );
    let pub_v1_json: Value = serde_json::from_slice(&pub_v1.stdout).expect("publish-tuf v1 JSON");
    assert_eq!(pub_v1_json["targets_version"], 1);
    assert_eq!(pub_v1_json["snapshot_version"], 1);
    assert_eq!(pub_v1_json["timestamp_version"], 1);

    // Save an untouched copy of v1 repository metadata so we can mount a rollback attack later!
    copy_dir_recursive(&tuf_repo_live, &tuf_repo_v1_backup);

    // 2. Publish TUF metadata v2 using `--key-in` (advancing targets/snapshot/timestamp to v2).
    let pub_v2 = run_oms_cmd(
        &oms_bin,
        &[
            "store",
            "publish-tuf",
            "--repo-dir",
            tuf_repo_live.to_str().unwrap(),
            "--trust-root",
            "oms-tuf-phase2",
            "--key-in",
            secret_key_path.to_str().unwrap(),
            "--key-out",
            secret_key_path.to_str().unwrap(),
            "--pubkey-out",
            pub_key_path.to_str().unwrap(),
            "--bootstrap-out",
            bootstrap_root_path.to_str().unwrap(),
            "--manifest",
            tool_files_manifest.to_str().unwrap(),
            "--binary",
            tool_files_bin.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        pub_v2.status.success(),
        "publish-tuf v2 failed: {}",
        String::from_utf8_lossy(&pub_v2.stderr)
    );
    let pub_v2_json: Value = serde_json::from_slice(&pub_v2.stdout).expect("publish-tuf v2 JSON");
    assert_eq!(pub_v2_json["targets_version"], 2);
    assert_eq!(pub_v2_json["snapshot_version"], 2);
    assert_eq!(pub_v2_json["timestamp_version"], 2);

    // 3. Serve v2 TUF repository over a real local loopback HTTP server.
    let active_repo = Arc::new(RwLock::new(tuf_repo_live.clone()));
    let (repo_url, shutdown_http, http_task) =
        spawn_static_tuf_http_server(Arc::clone(&active_repo)).await;

    // 4. `oms store grant` over live TUF HTTP!
    let grant_out = run_oms_cmd(
        &oms_bin,
        &[
            "store",
            "grant",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--repo-url",
            &repo_url,
            "--bootstrap-root",
            bootstrap_root_path.to_str().unwrap(),
            "--trust-root",
            "oms-tuf-phase2",
            "--module",
            "oms/tool-files",
            "--context",
            &context_arg,
            "--json",
        ],
    );
    assert!(
        grant_out.status.success(),
        "oms store grant (TUF) failed: {}",
        String::from_utf8_lossy(&grant_out.stderr)
    );
    let grant_json: Value = serde_json::from_slice(&grant_out.stdout).expect("grant JSON");
    assert_eq!(grant_json["module_id"], "oms/tool-files");
    assert_eq!(grant_json["trust_root_id"], "oms-tuf-phase2");

    // 5. `oms store install-tuf oms/tool-files` over live HTTP (Verus `oms-store-kernel` +
    //    `ArchiveBudget` + `openat2` extraction + Landlock/seccomp confined handshake!).
    let install_out = run_oms_cmd(
        &oms_bin,
        &[
            "store",
            "install-tuf",
            "oms/tool-files",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--repo-url",
            &repo_url,
            "--bootstrap-root",
            bootstrap_root_path.to_str().unwrap(),
            "--trust-root",
            "oms-tuf-phase2",
            "--context",
            &context_arg,
            "--json",
        ],
    );
    assert!(
        install_out.status.success(),
        "oms store install-tuf failed: {}",
        String::from_utf8_lossy(&install_out.stderr)
    );
    let install_json: Value =
        serde_json::from_slice(&install_out.stdout).expect("install-tuf JSON");
    assert_eq!(install_json["activated"], true);
    assert_eq!(install_json["grant_authorized"], true);
    let discovered = install_json["discovered_tools"]
        .as_array()
        .expect("discovered_tools array");
    assert!(
        discovered
            .iter()
            .any(|tool| tool.as_str() == Some("read_file"))
    );
    assert!(
        discovered
            .iter()
            .any(|tool| tool.as_str() == Some("list_dir"))
    );

    // 6. Swap the HTTP server to serve stale v1 metadata (`version 1 < high_water 2`):
    //    online `install-tuf` MUST reject the rollback attack via `oms-store-kernel::TufVerifierState`!
    *active_repo.write().unwrap() = tuf_repo_v1_backup;
    let rollback_out = run_oms_cmd(
        &oms_bin,
        &[
            "store",
            "install-tuf",
            "oms/tool-files",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--repo-url",
            &repo_url,
            "--bootstrap-root",
            bootstrap_root_path.to_str().unwrap(),
            "--trust-root",
            "oms-tuf-phase2",
            "--context",
            &context_arg,
            "--json",
        ],
    );
    assert!(
        !rollback_out.status.success(),
        "TUF rollback from v2 to v1 MUST fail closed!"
    );
    let rollback_err = String::from_utf8_lossy(&rollback_out.stderr);
    assert!(
        rollback_err.to_lowercase().contains("rollback"),
        "expected TimestampRollback / Rollback error, got: {rollback_err}"
    );

    // 7. Shut down the HTTP server completely and prove `--offline` install-tuf + `store verify`
    //    succeed with ZERO network access using cached `tuf_state.sqlite` metadata & artifacts!
    let _ = shutdown_http.send(true);
    let _ = http_task.await;

    let offline_out = run_oms_cmd(
        &oms_bin,
        &[
            "store",
            "install-tuf",
            "oms/tool-files",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--repo-url",
            &repo_url,
            "--bootstrap-root",
            bootstrap_root_path.to_str().unwrap(),
            "--trust-root",
            "oms-tuf-phase2",
            "--offline",
            "--context",
            &context_arg,
            "--json",
        ],
    );
    assert!(
        offline_out.status.success(),
        "offline install-tuf failed when HTTP server was down: {}",
        String::from_utf8_lossy(&offline_out.stderr)
    );

    let verify_out = run_oms_cmd(
        &oms_bin,
        &[
            "store",
            "verify",
            "oms/tool-files",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--context",
            &context_arg,
            "--json",
        ],
    );
    assert!(
        verify_out.status.success(),
        "oms store verify failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );

    // Clean up read-only immutable generations under `data_dir` before TempDir drop.
    let grant_store = oms_store::HostGrantStore::open(data_dir.join("grants.sqlite")).unwrap();
    let _ = oms_store::StoreManager::new(data_dir, grant_store).remove_all_managed_data();
}

// ============================================================================
// SCENARIO 2: Wasmtime ConfinedComponent (`ConfinedWasm`) inside SessionCoordinator
// ============================================================================

#[tokio::test]
async fn phase2_02_wasm_confined_component_in_session_coordinator() {
    let wasm_bytes = compiled_wasm_guest_component_bytes();

    let tmp = tempfile::tempdir().expect("tempdir");
    let workspace = tmp.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let expected_text = "Hello from Phase 2 ConfinedWasm inside SessionCoordinator!";
    std::fs::write(workspace.join("wasm_note.txt"), expected_text).unwrap();

    let epochs = LiveEpochFence::initial();
    let fs_broker = Arc::new(ConfinedFsCapBroker::new(epochs.clone()));
    let ws_handle = ResourceHandleId::new("workspace-root").unwrap();
    fs_broker.register_root(BrokeredRoot::open_default(ws_handle.clone(), &workspace).unwrap());

    // Load real `wasm32-wasip2` WIT guest component into `ToolRegistry` via
    // `ToolHost::load_wasm_component_with_caps` so `wasm_read_file` carries explicit
    // host-owned `CapabilitySpec::FsRead` while other tools stay zero-capability.
    let tool_host = ToolHost::new();
    let mut registry = ToolRegistry::new();
    let wasm_cfg = WasmComponentConfig::default().with_max_fuel(250_000);
    let loaded_tools = tool_host
        .load_wasm_component_with_caps(wasm_bytes, wasm_cfg, &mut registry, |desc| {
            if desc.name == "wasm_read_file" {
                vec![CapabilitySpec::FsRead {
                    root_handle: ws_handle.clone(),
                    subpath: None,
                    constraints: oms_contracts::FsConstraints::default(),
                }]
            } else {
                Vec::new()
            }
        })
        .await
        .expect("load_wasm_component_with_caps must succeed");
    assert!(loaded_tools.len() >= 2);

    let reg_read = registry
        .get("wasm_read_file")
        .expect("wasm_read_file registered");
    assert_eq!(reg_read.trust_class, TrustClass::ConfinedComponent);
    assert!(matches!(reg_read.backend, ToolBackend::ConfinedWasm(_)));

    // Script 2 multi-step user turns:
    // - Turn 1: `wasm_read_file` reads `wasm_note.txt` via `ConfinedFsCapBroker` -> Completed!
    // - Turn 2: `wasm_infinite_loop` hits Wasmtime fuel exhaustion -> clean `ToolOutcome::Failed`!
    let provider = Arc::new(ScriptedProvider::new(vec![
        make_tool_call_turn(
            "resp_wasm_t1_s1",
            vec![ToolCallSpec {
                logical_call_id: LogicalCallId::new(1),
                provider_call_id: Some(ProviderCallId::new("call_wasm_read_1").unwrap()),
                provider_item_id: None,
                tool_name: "wasm_read_file".to_owned(),
                arguments_json: json!({
                    "root_handle": "workspace-root",
                    "rel_path": "wasm_note.txt"
                }),
                execution_owner: ExecutionOwner::Host,
            }],
        ),
        make_text_turn(
            "resp_wasm_t1_s2",
            "Successfully read note via ConfinedWasm.",
        ),
        make_tool_call_turn(
            "resp_wasm_t2_s1",
            vec![ToolCallSpec {
                logical_call_id: LogicalCallId::new(2),
                provider_call_id: Some(ProviderCallId::new("call_wasm_loop_2").unwrap()),
                provider_item_id: None,
                tool_name: "wasm_infinite_loop".to_owned(),
                arguments_json: json!({}),
                execution_owner: ExecutionOwner::Host,
            }],
        ),
        make_text_turn(
            "resp_wasm_t2_s2",
            "Infinite loop was safely trapped by Wasmtime fuel limit.",
        ),
    ]));

    let store = SqliteSessionStore::open_in_memory().unwrap();
    let cfg = SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(202),
        BranchId::new(1),
        "phase2-wasm-model",
    );
    let mut coord = SessionCoordinator::builder(cfg, store, provider)
        .with_epochs(epochs)
        .with_tools(registry)
        .with_host_caps(fs_broker)
        .with_approval_channel(Arc::new(AutoApproveTrustedChannel))
        .create_session()
        .await
        .expect("create_session");

    // Turn 1: Authorized brokered file read through WIT `oms:plugin/host-caps::fs-read`.
    let turn1 = coord
        .run_turn("Read wasm_note.txt using the confined Wasm component")
        .await
        .expect("Turn 1 must succeed");
    assert_eq!(turn1.steps_executed, 2);
    assert_eq!(turn1.tool_results.len(), 1);
    match &turn1.tool_results[0].outcome {
        ToolOutcome::Completed { output } => {
            assert!(!output.is_error);
            assert_eq!(
                output.content_blocks,
                vec![ContentBlock::Text {
                    text: expected_text.to_owned()
                }]
            );
            assert_eq!(output.details_json["bytes_read"], expected_text.len());
        }
        other => panic!("expected Completed outcome for wasm_read_file, got {other:?}"),
    }

    // Turn 2: `wasm_infinite_loop` exhausts fuel -> cleanly translated to `ToolOutcome::Failed`
    // inside `SessionCoordinator` without crashing or poisoning the session!
    let turn2 = coord
        .run_turn("Run wasm_infinite_loop to verify fuel containment")
        .await
        .expect("Turn 2 must recover fuel trap into ToolOutcome::Failed cleanly");
    assert_eq!(turn2.steps_executed, 2);
    assert_eq!(turn2.tool_results.len(), 1);
    match &turn2.tool_results[0].outcome {
        ToolOutcome::Failed {
            error_code,
            message,
            ..
        } => {
            assert_eq!(error_code, "tool_execution_failed");
            assert!(
                message.to_lowercase().contains("fuel"),
                "expected fuel exhaustion diagnostic, got: {message}"
            );
        }
        other => panic!("expected Failed outcome on fuel exhaustion, got {other:?}"),
    }
    assert_eq!(
        turn2.final_text,
        "Infinite loop was safely trapped by Wasmtime fuel limit."
    );
}

// ============================================================================
// SCENARIO 3: Anthropic + Google Gemini + Mnemopi Recall + Observational WS
// ============================================================================

struct MnemopiBlobLoader {
    memory: Arc<MnemopiMemorySystem>,
}

impl ContributionBlobLoader for MnemopiBlobLoader {
    fn load_bytes(&self, blob_ref: &BlobRef) -> Result<Vec<u8>, SdkError> {
        self.memory
            .load_contribution_bytes(blob_ref)
            .map_err(SdkError::from)
    }
}

struct AnthropicFenceEpochs {
    fence: LiveEpochFence,
}

impl AnthropicEpochProvider for AnthropicFenceEpochs {
    fn current_epochs(&self) -> AnthropicEpochSnapshot {
        let cur = self.fence.current();
        AnthropicEpochSnapshot {
            lease_epoch: cur.lease_epoch,
            policy_epoch: cur.policy_epoch,
            capability_epoch: cur.capability_epoch,
        }
    }
}

struct AnthropicSqliteResolver {
    store: SqliteSessionStore,
    session_id: SessionId,
}

impl AnthropicContributionResolver for AnthropicSqliteResolver {
    fn resolve_contribution(&self, receipt: &InjectionReceipt) -> Option<String> {
        let bytes = self
            .store
            .load_receipt_content(&receipt.injection_id, self.session_id)
            .ok()?;
        String::from_utf8(bytes).ok()
    }
}

struct GoogleFenceEpochs {
    fence: LiveEpochFence,
}

impl GoogleEpochProvider for GoogleFenceEpochs {
    fn current_epochs(&self) -> GoogleEpochSnapshot {
        let cur = self.fence.current();
        GoogleEpochSnapshot {
            lease_epoch: cur.lease_epoch,
            policy_epoch: cur.policy_epoch,
            capability_epoch: cur.capability_epoch,
        }
    }
}

struct GoogleSqliteResolver {
    store: SqliteSessionStore,
    session_id: SessionId,
}

impl GoogleContributionResolver for GoogleSqliteResolver {
    fn resolve_contribution(&self, receipt: &InjectionReceipt) -> Option<String> {
        let bytes = self
            .store
            .load_receipt_content(&receipt.injection_id, self.session_id)
            .ok()?;
        String::from_utf8(bytes).ok()
    }
}

struct LookupPortTool;

#[async_trait]
impl Tool for LookupPortTool {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: "lookup_port".to_owned(),
            description: "Look up the active TLS port for a codename service.".to_owned(),
            input_schema_json: json!({
                "type": "object",
                "properties": {
                    "service": { "type": "string" }
                },
                "required": ["service"]
            }),
            scheduling_class: SchedulingClass::Read,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Low,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: Vec::new(),
        }
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        _ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        let svc = invocation
            .arguments_json
            .get("service")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        Ok(ToolOutput::text(format!(
            "service={svc} port=9443 owner=/home/alice_dev/services/{svc}"
        )))
    }
}

#[tokio::test]
async fn phase2_03_anthropic_and_google_with_mnemopi_and_observational_ws() {
    // 1. Spawn a live loopback WebSocket ingest server speaking the Observational protocol.
    let ws_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback WS ingest server");
    let ws_addr = ws_listener.local_addr().unwrap();
    let ws_url = format!("ws://{ws_addr}/ingest");
    let received_ws_items: Arc<Mutex<Vec<oms_observer_observational::ItemSpec>>> =
        Arc::new(Mutex::new(Vec::new()));
    let received_ws_ref = Arc::clone(&received_ws_items);
    let (ws_stop_tx, mut ws_stop_rx) = watch::channel(false);

    let ws_server_task = tokio::spawn(async move {
        let accepted = tokio::select! {
            _ = ws_stop_rx.changed() => return,
            res = ws_listener.accept() => res,
        };
        let Ok((tcp_stream, _)) = accepted else {
            return;
        };
        let mut ws = tokio_tungstenite::accept_async(tcp_stream)
            .await
            .expect("WS handshake");

        // Expect `ClientFrame::Hello` first and respond with `ServerFrame::Welcome`.
        if let Some(Ok(WsMessage::Text(hello_raw))) = ws.next().await {
            let hello: ClientFrame = serde_json::from_str(&hello_raw).expect("parse Hello");
            match hello {
                ClientFrame::Hello {
                    protocol,
                    session_id,
                } => {
                    assert_eq!(protocol, PROTOCOL_VERSION);
                    let welcome = ServerFrame::Welcome {
                        session_id: Some(session_id),
                        known_item_ids: Vec::new(),
                    };
                    let _ = ws
                        .send(WsMessage::Text(
                            serde_json::to_string(&welcome).unwrap().into(),
                        ))
                        .await;
                }
                other @ ClientFrame::Item { .. } => {
                    panic!("expected ClientFrame::Hello, got {other:?}")
                }
            }
        }

        loop {
            tokio::select! {
                _ = ws_stop_rx.changed() => {
                    if *ws_stop_rx.borrow() {
                        break;
                    }
                }
                msg = ws.next() => {
                    let Some(Ok(WsMessage::Text(raw))) = msg else {
                        break;
                    };
                    let frame: ClientFrame = serde_json::from_str(&raw).expect("parse ClientFrame");
                    if let ClientFrame::Item { seq, item } = frame {
                        received_ws_ref.lock().unwrap().push(item);
                        let ack = ServerFrame::Ack { seq };
                        let _ = ws
                            .send(WsMessage::Text(serde_json::to_string(&ack).unwrap().into()))
                            .await;
                    }
                }
            }
        }
    });

    // 2. Start `ObservationalObserver` masking OS username `"alice_dev"`.
    let observer = Arc::new(ObservationalObserver::start(ObserverConfig {
        ws_url,
        max_outbox_frames: 128,
        username_to_mask: "alice_dev".to_owned(),
        initial_backoff_ms: 20,
        max_backoff_ms: 200,
    }));

    // 3. Seed `MnemopiMemorySystem` with an episode + fact + triple + positive reward in shared scope.
    let shared_scope = ExecutionContextScope::Profile {
        profile_id: "phase2-aurora".to_owned(),
    };
    let skey = scope_key(&shared_scope);
    let mnemopi = Arc::new(MnemopiMemorySystem::open_in_memory().expect("open Mnemopi"));
    let mut ep_input = NewEpisodeInput::new(
        &skey,
        "AURORA service gateway listens on TLS port 9443 managed by /home/alice_dev/aurora.toml",
    );
    ep_input.placement = PromptRegion::TurnLocalRecall;
    let seeded_ep = mnemopi.insert_episode(ep_input).expect("insert_episode");
    mnemopi
        .insert_fact(&skey, &seeded_ep.id, "AURORA", "uses_port", "9443", 0.98)
        .expect("insert_fact");
    mnemopi
        .insert_triple(
            &skey,
            &seeded_ep.id,
            "AURORA",
            "deployed_on",
            "port_9443",
            1.0,
        )
        .expect("insert_triple");
    mnemopi
        .record_reward(&skey, &seeded_ep.id, true, Some(1_750_000_000_000))
        .expect("record_reward");

    let mnemopi_loader: Arc<dyn ContributionBlobLoader> = Arc::new(MnemopiBlobLoader {
        memory: Arc::clone(&mnemopi),
    });

    // =========================================================================
    // Part A: `AnthropicMessagesProvider` (signed thinking + tool_use -> replay)
    // =========================================================================
    let anth_sse_1 = concat!(
        "event: message_start\n",
        "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_anth_p2_1\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"claude-sonnet-4-5\",\"stop_reason\":null,\"usage\":{\"input_tokens\":42,\"output_tokens\":1}}}\n\n",
        "event: content_block_start\n",
        "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"thinking\":\"\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"Checking AURORA config for /home/alice_dev...\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"signature_delta\",\"signature\":\"sig_anth_phase2_verbatim_001\"}}\n\n",
        "event: content_block_stop\n",
        "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        "event: content_block_start\n",
        "data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_p2_aurora_1\",\"name\":\"lookup_port\",\"input\":{}}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"service\\\":\\\"aurora\\\"}\"}}\n\n",
        "event: content_block_stop\n",
        "data: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
        "event: message_delta\n",
        "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":25}}\n\n",
        "event: message_stop\n",
        "data: {\"type\":\"message_stop\"}\n\n"
    )
    .to_owned();

    let anth_sse_2 = concat!(
        "event: message_start\n",
        "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_anth_p2_2\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"claude-sonnet-4-5\",\"stop_reason\":null,\"usage\":{\"input_tokens\":68,\"output_tokens\":1}}}\n\n",
        "event: content_block_start\n",
        "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Anthropic verified AURORA runs on port 9443 for /home/alice_dev.\"}}\n\n",
        "event: content_block_stop\n",
        "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        "event: message_delta\n",
        "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":18}}\n\n",
        "event: message_stop\n",
        "data: {\"type\":\"message_stop\"}\n\n"
    )
    .to_owned();

    let (anth_origin, anth_captured, anth_server) =
        spawn_mock_sse_provider_server(vec![anth_sse_1, anth_sse_2]).await;
    let anth_endpoint = format!("{anth_origin}/v1/messages");

    // =========================================================================
    // Part B: `GoogleGeminiProvider` (`thoughtSignature` + `functionCall` -> replay)
    // =========================================================================
    let goog_sse_1 = "data: {\"responseId\":\"gem_p2_1\",\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"thought\":true,\"text\":\"Inspecting Gemini recall for /home/alice_dev\",\"thoughtSignature\":\"gsig_thought_p2_alpha\"},{\"functionCall\":{\"id\":\"gcall_p2_1\",\"name\":\"lookup_port\",\"args\":{\"service\":\"aurora\"}},\"thoughtSignature\":\"gsig_fcall_p2_beta\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":30,\"candidatesTokenCount\":14,\"thoughtsTokenCount\":6}}\n\n"
    .to_owned();

    let goog_sse_2 = "data: {\"responseId\":\"gem_p2_2\",\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"Gemini confirmed AURORA port 9443 for /home/alice_dev.\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":48,\"candidatesTokenCount\":12}}\n\n"
    .to_owned();

    let (goog_origin, goog_captured, goog_server) =
        spawn_mock_sse_provider_server(vec![goog_sse_1, goog_sse_2]).await;
    let goog_base_url = format!("{goog_origin}/v1beta");

    // Configure shared `ScopedHttpCredentialBroker` binding distinct secret handles to each origin.
    let epochs = LiveEpochFence::initial();
    let http_broker = Arc::new(ScopedHttpCredentialBroker::new(epochs.clone()).unwrap());
    let anth_secret = SecretHandleId::new("anthropic-p2-key").unwrap();
    let goog_secret = SecretHandleId::new("google-p2-key").unwrap();
    http_broker
        .register_secret(
            BrokerSecretEntry::new(
                anth_secret.clone(),
                "sk-ant-phase2-broker-only",
                vec![anth_origin],
                vec!["/v1/messages".to_owned()],
            )
            .unwrap(),
        )
        .unwrap();
    http_broker
        .register_secret(
            BrokerSecretEntry::new(
                goog_secret.clone(),
                "AIzaSyPhase2BrokerOnlyKey",
                vec![goog_origin],
                vec!["/v1beta".to_owned()],
            )
            .unwrap(),
        )
        .unwrap();

    let sqlite_store = SqliteSessionStore::open_in_memory().unwrap();

    // Run Anthropic session turn backed by Mnemopi + ObservationalObserver!
    let mut anth_tools = ToolRegistry::new();
    anth_tools
        .register_static(Arc::new(LookupPortTool))
        .unwrap();

    let mut anth_cfg = AnthropicMessagesConfig::new(
        &anth_endpoint,
        "claude-sonnet-4-5",
        ProviderAccountAffinity::new("acct-anth-p2").unwrap(),
        anth_secret,
    );
    anth_cfg.thinking = Some(AnthropicThinkingConfig::enabled_with_budget(2048));

    let anth_provider = Arc::new(
        AnthropicMessagesProvider::new(anth_cfg, Arc::clone(&http_broker) as _)
            .unwrap()
            .with_epoch_provider(Arc::new(AnthropicFenceEpochs {
                fence: epochs.clone(),
            }))
            .with_contribution_resolver(Arc::new(AnthropicSqliteResolver {
                store: sqlite_store.clone(),
                session_id: SessionId::new(301),
            })),
    );

    let mut coord_anth_cfg = SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(301),
        BranchId::new(1),
        "claude-sonnet-4-5",
    );
    coord_anth_cfg.context_scope = shared_scope.clone();

    let mut coord_anth =
        SessionCoordinator::builder(coord_anth_cfg, sqlite_store.clone(), anth_provider)
            .with_epochs(epochs.clone())
            .with_memory(Arc::clone(&mnemopi) as _, Some(Arc::clone(&mnemopi_loader)))
            .with_observer(Arc::clone(&observer) as _)
            .with_tools(anth_tools)
            .with_approval_channel(Arc::new(AutoApproveTrustedChannel))
            .create_session()
            .await
            .expect("create Anthropic session");

    let anth_summary = coord_anth
        .run_turn("What port does AURORA use for alice_dev?")
        .await
        .expect("Anthropic turn must succeed");
    assert_eq!(anth_summary.steps_executed, 2);
    assert_eq!(
        anth_summary.final_text,
        "Anthropic verified AURORA runs on port 9443 for /home/alice_dev."
    );
    assert_eq!(anth_summary.frozen_receipts.len(), 1);
    assert_eq!(
        anth_summary.frozen_receipts[0].delivery_state,
        DeliveryState::CanonicallyAdopted
    );
    assert!(
        anth_summary.frozen_receipts[0]
            .delivered_at_unix_ms
            .is_some()
    );

    let _ = anth_server.await;
    {
        let anth_reqs = anth_captured.lock().unwrap();
        assert_eq!(anth_reqs.len(), 2);
        assert_eq!(
            anth_reqs[0].headers.get("x-api-key").map(String::as_str),
            Some("sk-ant-phase2-broker-only")
        );
        assert_eq!(anth_reqs[0].body_json["model"], "claude-sonnet-4-5");
        assert!(
            anth_reqs[0].body_text.contains("9443"),
            "Mnemopi polyphonic recall contribution must be injected into Anthropic prompt"
        );
        assert!(
            anth_reqs[1]
                .body_text
                .contains("sig_anth_phase2_verbatim_001"),
            "Anthropic step 2 request must replay verbatim signed thinking block"
        );
        assert!(
            anth_reqs[1].body_text.contains("tool_result"),
            "Anthropic step 2 request must carry tool_result"
        );
    }

    // Run Google Gemini session turn backed by Mnemopi + ObservationalObserver!
    let mut goog_tools = ToolRegistry::new();
    goog_tools
        .register_static(Arc::new(LookupPortTool))
        .unwrap();

    let mut goog_cfg = GoogleGeminiConfig::new(
        &goog_base_url,
        "gemini-2.5-pro",
        ProviderAccountAffinity::new("acct-goog-p2").unwrap(),
        goog_secret,
    );
    goog_cfg.thinking = Some(GoogleThinkingConfig::with_budget(1024));

    let goog_sqlite_store = SqliteSessionStore::open_in_memory().unwrap();
    let goog_provider = Arc::new(
        GoogleGeminiProvider::new(goog_cfg, Arc::clone(&http_broker) as _)
            .unwrap()
            .with_epoch_provider(Arc::new(GoogleFenceEpochs {
                fence: epochs.clone(),
            }))
            .with_contribution_resolver(Arc::new(GoogleSqliteResolver {
                store: goog_sqlite_store.clone(),
                session_id: SessionId::new(302),
            })),
    );

    let mut coord_goog_cfg = SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(302),
        BranchId::new(1),
        "gemini-2.5-pro",
    );
    coord_goog_cfg.context_scope = shared_scope;

    let mut coord_goog =
        SessionCoordinator::builder(coord_goog_cfg, goog_sqlite_store, goog_provider)
            .with_epochs(epochs)
            .with_memory(Arc::clone(&mnemopi) as _, Some(mnemopi_loader))
            .with_observer(Arc::clone(&observer) as _)
            .with_tools(goog_tools)
            .with_approval_channel(Arc::new(AutoApproveTrustedChannel))
            .create_session()
            .await
            .expect("create Google session");

    let goog_summary = coord_goog
        .run_turn("Confirm AURORA TLS port via Gemini for alice_dev")
        .await
        .expect("Google Gemini turn must succeed");
    assert_eq!(goog_summary.steps_executed, 2);
    assert_eq!(
        goog_summary.final_text,
        "Gemini confirmed AURORA port 9443 for /home/alice_dev."
    );
    assert_eq!(goog_summary.frozen_receipts.len(), 1);

    let _ = goog_server.await;
    {
        let goog_reqs = goog_captured.lock().unwrap();
        assert_eq!(goog_reqs.len(), 2);
        assert!(
            !goog_reqs[0].path_and_query.contains("AIzaSy"),
            "Google provider must never embed raw API key in URL query parameters"
        );
        assert_eq!(
            goog_reqs[0]
                .headers
                .get("x-goog-api-key")
                .map(String::as_str),
            Some("AIzaSyPhase2BrokerOnlyKey")
        );
        assert!(
            goog_reqs[1].body_text.contains("gsig_thought_p2_alpha")
                && goog_reqs[1].body_text.contains("gsig_fcall_p2_beta"),
            "Google step 2 request must replay verbatim thoughtSignature on thought and functionCall parts"
        );
        assert!(
            goog_reqs[1].body_text.contains("functionResponse"),
            "Google step 2 request must carry functionResponse"
        );
    }

    // Wait for `ObservationalObserver` to flush & receive cumulative WebSocket ACKs!
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let snap = observer.metrics_snapshot();
        if snap.enqueued >= 10 && snap.acked >= snap.enqueued {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for ObservationalObserver WS acks: {snap:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let placeholder = observer.masker().placeholder().to_owned();
    let ws_items = received_ws_items.lock().unwrap().clone();
    assert!(
        ws_items.len() >= 10,
        "expected >= 10 streamed trajectory items across Anthropic & Google turns, got {}",
        ws_items.len()
    );

    let mut saw_message = false;
    let mut saw_reasoning = false;
    let mut saw_tool_call = false;
    let mut saw_tool_result = false;

    for item in &ws_items {
        // Every streamed item ID must be a valid RFC 9562 UUIDv8!
        assert_eq!(item.id.get_version_num(), 8);
        let dumped = serde_json::to_string(item).unwrap();
        assert!(
            !dumped.contains("alice_dev"),
            "OS username `alice_dev` leaked unmasked over Observational WS: {dumped}"
        );
        match item.kind {
            ItemKind::Message => saw_message = true,
            ItemKind::Reasoning => saw_reasoning = true,
            ItemKind::ToolCall => saw_tool_call = true,
            ItemKind::ToolResult => saw_tool_result = true,
            _ => {}
        }
    }
    assert!(saw_message && saw_reasoning && saw_tool_call && saw_tool_result);
    assert!(
        ws_items
            .iter()
            .any(|it| serde_json::to_string(it).unwrap().contains(&placeholder)),
        "expected 3-word masked placeholder `{placeholder}` in streamed items"
    );

    // Confirm Mnemopi retention outbox records were delivered!
    assert!(mnemopi.retention_count(SessionId::new(301)).unwrap() >= 2);
    assert!(mnemopi.retention_count(SessionId::new(302)).unwrap() >= 2);

    let _ = ws_stop_tx.send(true);
    let _ = ws_server_task.await;
}

// ============================================================================
// SCENARIO 4: Confined MCP Bridge + ShellTool + ModeGate + Shake & Snapcompact
// ============================================================================

#[tokio::test]
async fn phase2_04_mcp_bridge_shell_and_middleware_modes_compaction() {
    let mock_mcp_bin = ensure_mock_mcp_server_binary();
    let tmp = tempfile::tempdir().expect("tempdir");
    let workspace = tmp.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();

    let session_id = SessionId::new(404);
    let auth_domain = AuthorizationDomain::new("session:404:branch:1").unwrap();

    // 1. Verify `oms-kernel` transitive delegation non-amplification on `McpServerPrincipal`.
    let mut parent_flags = CapFlags::empty();
    parent_flags.fs_read = true;
    parent_flags.delegate = true;
    let parent_caps = CapabilitySet {
        flags: parent_flags,
        resource_scope: ResourceScope::Any,
        secret_scope: ResourceScope::Empty,
    };

    let mut amplified_flags = CapFlags::empty();
    amplified_flags.fs_read = true;
    amplified_flags.fs_write = true; // Parent does NOT hold `fs_write`!
    let amplified_caps = CapabilitySet {
        flags: amplified_flags,
        resource_scope: ResourceScope::Any,
        secret_scope: ResourceScope::Empty,
    };
    let amp_err = McpServerPrincipal::attenuate(
        "mock",
        session_id,
        auth_domain.clone(),
        parent_caps,
        amplified_caps,
    )
    .expect_err("MCP server requesting broader caps than parent MUST fail closed");
    assert!(matches!(amp_err, McpError::AuthorityAmplification { .. }));

    // Attenuate valid read-only child capabilities (`granted_caps ⊆ parent_caps`).
    let mut read_only_flags = CapFlags::empty();
    read_only_flags.fs_read = true;
    let requested_mcp_caps = CapabilitySet {
        flags: read_only_flags,
        resource_scope: ResourceScope::Any,
        secret_scope: ResourceScope::Empty,
    };
    let principal = Arc::new(
        McpServerPrincipal::attenuate(
            "mock",
            session_id,
            auth_domain.clone(),
            parent_caps,
            requested_mcp_caps,
        )
        .expect("valid attenuated MCP principal"),
    );

    // 2. Spawn live OS-confined `StdioMcpClient` (`oms_mock_mcp_server` under Landlock + seccomp).
    let mcp_policy = ConfinementPolicy::new(&mock_mcp_bin, auth_domain.as_str())
        .with_allow_network(false)
        .with_allow_subprocess(false);
    let mcp_client = Arc::new(
        StdioMcpClient::spawn_confined(
            Arc::clone(&principal),
            mcp_policy,
            std::iter::empty::<&str>(),
            McpClientConfig::default(),
        )
        .await
        .expect("spawn confined StdioMcpClient"),
    );
    assert_eq!(mcp_client.server_info().name, "oms-mock-mcp-server");

    let discovered_mcp = mcp_client.list_tools().await.expect("MCP tools/list");
    let echo_info = discovered_mcp
        .into_iter()
        .find(|tool| tool.name == "echo")
        .expect("echo tool in MCP server");
    let mcp_echo_tool = Arc::new(
        McpBridgedTool::new(Arc::clone(&mcp_client) as _, echo_info).expect("wrap McpBridgedTool"),
    );
    assert_eq!(mcp_echo_tool.descriptor().tool_id, "mcp__mock__echo");
    assert_eq!(
        mcp_echo_tool.descriptor().scheduling_class,
        SchedulingClass::Read
    );

    // 3. Exercise `analyze_shell_command` risk & pre-spawn control-character analyzer.
    let blocked_analysis = analyze_shell_command("printf 'hi\x1b[31m'");
    assert!(blocked_analysis.is_blocked());
    assert!(matches!(
        blocked_analysis.primary_risk,
        ShellRisk::BlockedControlChars { .. }
    ));

    let benign_analysis = analyze_shell_command("ls -la");
    assert!(!benign_analysis.is_blocked());
    assert_eq!(benign_analysis.primary_risk, ShellRisk::Benign);

    let redirect_analysis = analyze_shell_command("echo data > out.txt");
    assert!(!redirect_analysis.is_blocked());
    assert_eq!(redirect_analysis.primary_risk, ShellRisk::OutputRedirection);
    assert!(
        redirect_analysis
            .derived_capabilities
            .iter()
            .any(|capability| matches!(capability, CapabilitySpec::FsWrite { .. }))
    );

    let shell_tool = Arc::new(ShellTool::new(ShellToolConfig::new(&workspace)));
    assert_eq!(
        shell_tool.descriptor().scheduling_class,
        SchedulingClass::Exec
    );

    // 4. Register both `mcp__mock__echo` (`Read`) and `shell` (`Exec`) + `ModeGateMiddleware` in `Plan` mode!
    let mut registry = ToolRegistry::new();
    registry
        .register_static(Arc::clone(&mcp_echo_tool) as _)
        .unwrap();
    registry
        .register_static(Arc::clone(&shell_tool) as _)
        .unwrap();

    let mode_gate = Arc::new(ModeGateMiddleware::new(
        AgentMode::Plan,
        MnemopiMemorySystem::default_module_identity(),
    ));
    mode_gate.register_tool_descriptor(&mcp_echo_tool.descriptor());
    mode_gate.register_tool_descriptor(&shell_tool.descriptor());

    let provider = Arc::new(ScriptedProvider::new(vec![
        // Turn 1 (`AgentMode::Plan`): `mcp__mock__echo` (`Read`) allowed, `shell` (`Exec`) denied!
        make_tool_call_turn(
            "resp_p4_t1_s1",
            vec![
                ToolCallSpec {
                    logical_call_id: LogicalCallId::new(1),
                    provider_call_id: Some(ProviderCallId::new("call_mcp_1").unwrap()),
                    provider_item_id: None,
                    tool_name: "mcp__mock__echo".to_owned(),
                    arguments_json: json!({ "message": "plan-mode-read-ok" }),
                    execution_owner: ExecutionOwner::Host,
                },
                ToolCallSpec {
                    logical_call_id: LogicalCallId::new(2),
                    provider_call_id: Some(ProviderCallId::new("call_sh_2").unwrap()),
                    provider_item_id: None,
                    tool_name: "shell".to_owned(),
                    arguments_json: json!({ "command": "echo should_not_exist > blocked.txt" }),
                    execution_owner: ExecutionOwner::Host,
                },
            ],
        ),
        make_text_turn(
            "resp_p4_t1_s2",
            "Plan mode permitted read-only MCP echo and blocked shell exec. "
                .repeat(12)
                .as_str(),
        ),
        // Turn 2 (`AgentMode::Normal`): `shell` (`Exec`) now permitted and executes!
        make_tool_call_turn(
            "resp_p4_t2_s1",
            vec![ToolCallSpec {
                logical_call_id: LogicalCallId::new(3),
                provider_call_id: Some(ProviderCallId::new("call_sh_3").unwrap()),
                provider_item_id: None,
                tool_name: "shell".to_owned(),
                arguments_json: json!({ "command": "printf 'shell-normal-mode-ok'" }),
                execution_owner: ExecutionOwner::Host,
            }],
        ),
        make_text_turn(
            "resp_p4_t2_s2",
            "Normal mode executed shell command cleanly.",
        ),
    ]));

    let store = SqliteSessionStore::open_in_memory().unwrap();
    let mut cfg = SessionCoordinatorConfig::new(
        EngineId::new(1),
        session_id,
        BranchId::new(1),
        "phase2-mcp-shell-model",
    );
    cfg.authorization_domain = auth_domain;

    let mode_contribs = mode_gate
        .contribute_prompt(session_id, BranchId::new(1), &cfg.context_scope)
        .await
        .expect("mode_gate contribute_prompt");
    let mut mode_blob_loader = InMemoryBlobLoader::new();
    for contribution in &mode_contribs {
        mode_blob_loader.insert(
            contribution.content_ref.clone(),
            b"Active mode: PLAN. Only read-only exploration tools are permitted; write and exec tools are denied.".to_vec(),
        );
    }

    let mut coord = SessionCoordinator::builder(cfg, store, provider)
        .with_tools(registry)
        .with_middleware(Arc::clone(&mode_gate) as _)
        .with_contribution_loader(Arc::new(mode_blob_loader))
        .with_approval_channel(Arc::new(AutoApproveTrustedChannel))
        .create_session()
        .await
        .expect("create_session");

    // Execute Turn 1 in `AgentMode::Plan`.
    let turn1 = coord
        .run_turn("Explore using MCP and attempt shell in Plan mode")
        .await
        .expect("Turn 1 must succeed");
    assert_eq!(turn1.tool_results.len(), 2);
    match &turn1.tool_results[0].outcome {
        ToolOutcome::Completed { output } => {
            assert_eq!(
                output.content_blocks,
                vec![ContentBlock::Text {
                    text: "echo:plan-mode-read-ok".to_owned()
                }]
            );
        }
        other => panic!("expected MCP read tool Completed in Plan mode, got {other:?}"),
    }
    match &turn1.tool_results[1].outcome {
        ToolOutcome::Denied { reason, .. } => {
            assert!(
                reason.to_lowercase().contains("plan"),
                "expected Plan mode denial reason, got: {reason}"
            );
        }
        other => panic!("expected ShellTool Denied in Plan mode, got {other:?}"),
    }
    assert!(
        !workspace.join("blocked.txt").exists(),
        "denied shell command in Plan mode must never touch the filesystem!"
    );

    // Switch `ModeGateMiddleware` to `AgentMode::Normal` and execute Turn 2!
    mode_gate.set_mode(AgentMode::Normal);
    assert_eq!(mode_gate.mode(), AgentMode::Normal);

    let turn2 = coord
        .run_turn("Now execute shell command in Normal mode")
        .await
        .expect("Turn 2 must succeed");
    assert_eq!(turn2.tool_results.len(), 1);
    match &turn2.tool_results[0].outcome {
        ToolOutcome::Completed { output } => {
            assert!(!output.is_error);
            let txt = match &output.content_blocks[0] {
                ContentBlock::Text { text } => text.as_str(),
                other => panic!("expected Text block, got {other:?}"),
            };
            assert!(txt.contains("shell-normal-mode-ok"), "got output: {txt}");
        }
        other => panic!("expected ShellTool Completed in Normal mode, got {other:?}"),
    }

    // 5. Revoke parent authority on `McpServerPrincipal`: kills confined child tree immediately!
    let killed = principal
        .revoke_parent()
        .await
        .expect("revoke_parent must succeed");
    assert_eq!(killed.len(), 1);
    assert!(principal.is_revoked());
    let post_revoke = mcp_client
        .call_tool("echo", json!({ "message": "late" }))
        .await;
    assert!(matches!(post_revoke, Err(McpError::Revoked { .. })));

    // 6. Run `ShakeCompaction` + `SnapcompactPlanner` over the resulting session transcript!
    let original_transcript = coord.transcript().to_vec();
    assert_eq!(original_transcript.len(), 8);

    // Pair Assistant ToolCall + ToolResult entries as atomic exchange groups so Stage 3 never splits them.
    let constraints = ProjectionConstraints {
        atomic_exchange_groups: vec![vec![2, 3], vec![6, 7]],
        ..ProjectionConstraints::default()
    };
    let mut entry_costs = BTreeMap::new();
    for msg in &original_transcript {
        entry_costs.insert(msg.entry_id, 200);
    }
    let context_limit = 600; // 80% hysteresis target = 480 < initial_cost 1600!
    let rev = coord.observed_rev();
    let overlay = ShakeCompaction::default()
        .plan(
            &original_transcript,
            &ShakeRequest {
                source_revision: rev,
                current_revision: rev,
                context_limit,
                constraints,
                entry_costs,
                dead_weight_entry_ids: BTreeSet::from([1]),
            },
        )
        .expect("ShakeCompaction::plan");

    assert!(fits_hysteresis_budget(overlay.retained_cost, context_limit));
    assert!(overlay.retained_cost <= 480);
    let projected = overlay.apply(&original_transcript);
    // Original transcript slice was NEVER mutated in place.
    assert_eq!(coord.transcript().len(), 8);
    assert!(projected.len() < original_transcript.len());

    // Exercise `SnapcompactPlanner` over both Latin transcript dump and >=25% CJK archive text.
    let snap_planner = SnapcompactPlanner::default();
    let latin_archive = serde_json::to_string(&projected).unwrap().repeat(25);
    let latin_plan = snap_planner.plan(ProviderFamily::Anthropic, &latin_archive);
    assert_eq!(latin_plan.primary_shape, SnapShape::Anthropic11x16Bw);
    assert!(!latin_plan.cjk_auto_switched);
    assert_ne!(
        latin_plan.frames,
        [] as [oms_middleware_core::PlannedFrame; 0]
    );
    assert!(latin_plan.frames.len() <= MAX_FRAMES_DEFAULT);

    let cjk_archive = "系統安全壓縮測試與記憶歸檔驗證 Session Transcript ".repeat(80);
    let cjk_plan = snap_planner.plan(ProviderFamily::Anthropic, &cjk_archive);
    assert!(cjk_plan.cjk_auto_switched);
    assert_eq!(cjk_plan.primary_shape, SnapShape::Cjk16Bw);
    assert!(cjk_plan.frames.len() <= MAX_FRAMES_DEFAULT);
}

// ============================================================================
// SCENARIO 5: TUI + TSP + ACP + Daemon UDS + JSONL v3 -> v4 CLI Roundtrip
// ============================================================================

struct EscapingDetailsTool;

#[async_trait]
impl Tool for EscapingDetailsTool {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: "tui_audited_tool".to_owned(),
            description: "High-severity tool requiring trusted TUI approval.".to_owned(),
            input_schema_json: json!({
                "type": "object",
                "properties": {
                    "target": { "type": "string" }
                },
                "required": ["target"]
            }),
            scheduling_class: SchedulingClass::Write,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::High,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: Vec::new(),
        }
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        _ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        let target = invocation
            .arguments_json
            .get("target")
            .and_then(Value::as_str)
            .unwrap_or("none");
        // Include hostile raw ANSI/OSC escape sequences to verify TUI + TSP sanitization!
        Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text {
                text: format!("updated {target}\x1b]52;c;evil\x07"),
            }],
            details_json: json!({
                "status": "ok\x1b[31m",
                "target": target,
            }),
            is_error: false,
            artifacts: Vec::new(),
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn phase2_05_tui_tsp_acp_daemon_and_jsonl_v3_v4_cli_roundtrip() {
    let oms_bin = ensure_oms_cli_binary();
    let tmp = tempfile::tempdir().expect("tempdir");

    // =========================================================================
    // Part A: `oms session import-v3` -> `export-v4` -> `import-v4` via real CLI
    // =========================================================================
    let v3_path = tmp.path().join("legacy_v3.jsonl");
    let v4_path = tmp.path().join("exported_v4.jsonl");
    let data_dir_a = tmp.path().join("data-a");
    let data_dir_b = tmp.path().join("data-b");

    let title_slot = format_v3_title_slot(
        "Phase 2 Legacy Migration",
        Some("user"),
        "2026-12-18T10:00:00Z",
    )
    .expect("256-byte v3 title slot");
    assert_eq!(title_slot.len(), 256);

    let v3_lines = [
        serde_json::to_string(&json!({
            "type": "session",
            "version": 3,
            "id": "legacy-soup-session-77",
            "timestamp": "2026-12-18T10:00:00Z",
            "cwd": "/workspace/oms-next"
        }))
        .unwrap(),
        serde_json::to_string(&json!({
            "type": "message",
            "id": "e1",
            "parentId": null,
            "timestamp": "2026-12-18T10:00:01Z",
            "message": {
                "role": "user",
                "content": [{ "type": "text", "text": "Inspect Cargo.toml" }]
            }
        }))
        .unwrap(),
        serde_json::to_string(&json!({
            "type": "message",
            "id": "e2",
            "parentId": "e1",
            "timestamp": "2026-12-18T10:00:02Z",
            "message": {
                "role": "assistant",
                "content": [
                    {
                        "type": "toolCall",
                        "id": "call_v3_1",
                        "name": "read_file",
                        "arguments": { "path": "Cargo.toml" }
                    }
                ]
            }
        }))
        .unwrap(),
        serde_json::to_string(&json!({
            "type": "message",
            "id": "e3",
            "parentId": "e2",
            "timestamp": "2026-12-18T10:00:03Z",
            "message": {
                "role": "toolResult",
                "toolCallId": "call_v3_1",
                "toolName": "read_file",
                "content": [{ "type": "text", "text": "[workspace]\nresolver = \"2\"" }],
                "isError": false
            }
        }))
        .unwrap(),
        serde_json::to_string(&json!({
            "type": "message",
            "id": "e4",
            "parentId": "e3",
            "timestamp": "2026-12-18T10:00:04Z",
            "message": {
                "role": "assistant",
                "content": [{ "type": "text", "text": "Workspace uses resolver 2." }]
            }
        }))
        .unwrap(),
    ];
    let full_v3 = format!("{title_slot}{}\n", v3_lines.join("\n"));
    std::fs::write(&v3_path, full_v3).unwrap();

    let import_v3_out = run_oms_cmd(
        &oms_bin,
        &[
            "session",
            "import-v3",
            "--data-dir",
            data_dir_a.to_str().unwrap(),
            "--jsonl",
            v3_path.to_str().unwrap(),
            "--session-id",
            "77",
            "--json",
        ],
    );
    assert!(
        import_v3_out.status.success(),
        "oms session import-v3 failed: {}",
        String::from_utf8_lossy(&import_v3_out.stderr)
    );
    let v3_report: V3ImportReport =
        serde_json::from_slice(&import_v3_out.stdout).expect("parse V3ImportReport");
    assert!(v3_report.had_title_slot);
    assert_eq!(v3_report.title.as_deref(), Some("Phase 2 Legacy Migration"));
    assert_eq!(v3_report.imported_message_count, 4);
    assert_eq!(v3_report.paired_tool_call_count, 1);

    let export_v4_out = run_oms_cmd(
        &oms_bin,
        &[
            "session",
            "export-v4",
            "--data-dir",
            data_dir_a.to_str().unwrap(),
            "--session-id",
            "77",
            "--out",
            v4_path.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        export_v4_out.status.success(),
        "oms session export-v4 failed: {}",
        String::from_utf8_lossy(&export_v4_out.stderr)
    );
    let raw_v4 = std::fs::read_to_string(&v4_path).expect("read v4 file");
    let first_v4_line: Value =
        serde_json::from_str(raw_v4.lines().next().unwrap()).expect("v4 header JSON");
    assert_eq!(first_v4_line["type"], "oms_session_v4");
    assert_eq!(first_v4_line["schema_version"], 4);

    let import_v4_out = run_oms_cmd(
        &oms_bin,
        &[
            "session",
            "import-v4",
            "--data-dir",
            data_dir_b.to_str().unwrap(),
            "--jsonl",
            v4_path.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        import_v4_out.status.success(),
        "oms session import-v4 failed: {}",
        String::from_utf8_lossy(&import_v4_out.stderr)
    );

    let store_a = SqliteSessionStore::open(data_dir_a.join("sessions.sqlite")).unwrap();
    let store_b = SqliteSessionStore::open(data_dir_b.join("sessions.sqlite")).unwrap();
    let tx_a = store_a
        .load_transcript(SessionId::new(77), BranchId::new(1))
        .await
        .unwrap();
    let tx_b = store_b
        .load_transcript(SessionId::new(77), BranchId::new(1))
        .await
        .unwrap();
    assert_eq!(tx_a, tx_b, "JSONL v4 CLI roundtrip must be lossless");
    assert_eq!(tx_b[0].role, MessageRole::User);
    assert_eq!(tx_b[3].role, MessageRole::Assistant);

    // =========================================================================
    // Part B: Live `oms-daemon` UDS (`0o600`), CLI `daemon ping`, Lease Fencing & Wire Redaction
    // =========================================================================
    let sock_path = tmp.path().join("omsd.sock");
    let daemon_handle = DaemonServer::bind(&sock_path, DaemonServices::new())
        .expect("bind DaemonServer")
        .spawn();
    let sock_mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(sock_mode, 0o600, "daemon UDS must enforce 0o600");

    // Ping via the real `oms daemon ping` CLI subcommand!
    let ping_cli = run_oms_cmd(
        &oms_bin,
        &[
            "daemon",
            "ping",
            "--socket",
            sock_path.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        ping_cli.status.success(),
        "oms daemon ping failed: {}",
        String::from_utf8_lossy(&ping_cli.stderr)
    );
    let ping_json: Value = serde_json::from_slice(&ping_cli.stdout).unwrap();
    assert_eq!(ping_json["status"], "pong");

    let mut dclient = DaemonClient::connect(&sock_path)
        .await
        .expect("connect UDS");
    let sid = SessionId::new(77);
    let lease1 = dclient
        .claim_lease(
            sid,
            LeaseHolder {
                engine_id: EngineId::new(10),
                pid: 1000,
                started_at_unix_ms: 1_750_000_000_000,
            },
            60_000,
        )
        .await
        .expect("claim_lease");
    assert_eq!(lease1.lease_epoch, LeaseEpoch::new(1));

    let lease2 = dclient
        .takeover_lease(
            sid,
            LeaseHolder {
                engine_id: EngineId::new(20),
                pid: 2000,
                started_at_unix_ms: 1_750_000_001_000,
            },
            60_000,
            "cli-resume-takeover",
        )
        .await
        .expect("takeover_lease");
    assert_eq!(lease2.lease_epoch, LeaseEpoch::new(2));

    // Stale writer `(engine 10, epoch 1)` MUST be fenced out!
    assert!(
        dclient
            .validate_mutation(sid, EngineId::new(10), LeaseEpoch::new(1))
            .await
            .is_err()
    );
    assert_eq!(
        dclient
            .validate_mutation(sid, EngineId::new(20), LeaseEpoch::new(2))
            .await
            .expect("active lease holder admitted"),
        LeaseEpoch::new(2)
    );

    // Upsert credential with refresh/client/dpop secrets -> verify raw UDS wire bytes are 100% scrubbed!
    let etag = dclient
        .upsert_credential(StoredCredentialInput {
            credential_id: "cred-anth-oauth".to_owned(),
            provider: "anthropic".to_owned(),
            account_label: Some("team-prod".to_owned()),
            access_token: Some("at_public_short_lived".to_owned()),
            expires_at_unix_ms: Some(1_900_000_000_000),
            refresh_token: Some("rt_ULTRA_SECRET_REFRESH_999".to_owned()),
            client_secret: Some("cs_ULTRA_SECRET_CLIENT_888".to_owned()),
            dpop_private_key: Some("dpop_ULTRA_SECRET_PRIVKEY_777".to_owned()),
            metadata: json!({
                "tier": "max",
                "nested": { "refresh_token": "rt_NESTED_SECRET_666" }
            }),
        })
        .await
        .expect("upsert_credential");
    assert!(etag >= 1);

    let (raw_wire_bytes, _snap) = dclient
        .auth_snapshot_with_wire_bytes(None)
        .await
        .expect("auth_snapshot_with_wire_bytes");
    let raw_wire_str = String::from_utf8_lossy(&raw_wire_bytes);
    for forbidden in [
        "rt_ULTRA_SECRET_REFRESH_999",
        "cs_ULTRA_SECRET_CLIENT_888",
        "dpop_ULTRA_SECRET_PRIVKEY_777",
        "rt_NESTED_SECRET_666",
        "refresh_token",
        "client_secret",
        "dpop_private_key",
    ] {
        assert!(
            !raw_wire_str.contains(forbidden),
            "AuthBroker leaked `{forbidden}` onto UDS wire: {raw_wire_str}"
        );
    }
    assert!(raw_wire_str.contains("cred-anth-oauth"));
    drop(dclient);
    daemon_handle.shutdown().await;

    // =========================================================================
    // Part C: `oms-frontend-tui` (`TestBackend` + Tern `TSP` + isolated `TrustedTuiApprovalChannel`)
    // =========================================================================
    let (trusted_channel, mut trusted_driver, untrusted_ui) =
        TrustedTuiApprovalChannel::new_isolated(16, Duration::from_secs(5));

    // R16: Untrusted UI handle CANNOT inject or forge an approval decision!
    let forge_err = untrusted_ui
        .submit_ui_event(UntrustedUiEvent::AttemptedApprovalInjection {
            approval_id: "forged-1".to_owned(),
            forged_approve: true,
        })
        .await
        .expect_err("untrusted UI approval injection MUST be rejected");
    assert_eq!(forge_err, ApprovalChannelError::UntrustedChannelRejected);

    let mut tui_tools = ToolRegistry::new();
    tui_tools
        .register_static(Arc::new(EscapingDetailsTool))
        .unwrap();

    let tui_provider = Arc::new(ScriptedProvider::new(vec![
        make_tool_call_turn(
            "resp_tui_1",
            vec![ToolCallSpec {
                logical_call_id: LogicalCallId::new(1),
                provider_call_id: Some(ProviderCallId::new("call_tui_1").unwrap()),
                provider_item_id: None,
                tool_name: "tui_audited_tool".to_owned(),
                arguments_json: json!({ "target": "config.toml" }),
                execution_owner: ExecutionOwner::Host,
            }],
        ),
        make_text_turn("resp_tui_2", "Approved update applied cleanly."),
    ]));

    let tui_store = SqliteSessionStore::open_in_memory().unwrap();
    let tui_cfg = SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(505),
        BranchId::new(1),
        "phase2-tui-model",
    );
    let mut tui_coord = SessionCoordinator::builder(tui_cfg, tui_store, tui_provider)
        .with_tools(tui_tools)
        .with_approval_channel(Arc::new(trusted_channel))
        .create_session()
        .await
        .expect("create TUI session");

    let mut ev_rx = tui_coord.subscribe_events();

    // Drive the trusted operator approval concurrently while rendering the modal in `TuiAppState`!
    let approver_task = tokio::spawn(async move {
        let req = trusted_driver
            .next_request()
            .await
            .expect("receive ApprovalRequest on TrustedApprovalDriver");
        let mut modal_state = TuiAppState::new();
        modal_state.show_approval_modal(req.clone());
        let modal_buf = render_to_test_buffer(&modal_state, 100, 28);
        let modal_rendered = buffer_to_string(&modal_buf);
        assert!(modal_rendered.contains("Trusted Approval Required [Layer]"));
        assert!(modal_rendered.contains("tui_audited_tool"));

        trusted_driver
            .submit_trusted_key(&req.approval_id, ApprovalChoice::ApproveOnce)
            .await
            .expect("submit_trusted_key");
    });

    let tui_summary = tui_coord
        .run_turn("Update config.toml")
        .await
        .expect("TUI turn must succeed after trusted approval");
    approver_task.await.unwrap();
    assert_eq!(tui_summary.final_text, "Approved update applied cleanly.");

    let mut app_state = TuiAppState::new();
    app_state.push_user_message("Update config.toml");
    while let Ok(ev) = ev_rx.try_recv() {
        app_state.apply_event(&ev);
    }

    let buf = render_to_test_buffer(&app_state, 110, 30);
    let rendered = buffer_to_string(&buf);
    assert!(rendered.contains("OMS Transcript [Main]"));
    assert!(rendered.contains("Approved update applied cleanly."));
    assert!(rendered.contains("tui_audited_tool"));
    assert!(
        !rendered.contains('\x1b'),
        "rendered TestBackend buffer must never contain raw ESC from tool output"
    );

    // Encode & decode Tern Surface Protocol (`TSP`) APC frames for `Main` and `Dock`!
    let tsp_frames = app_state.project_tsp_frames("main-surface");
    assert_eq!(tsp_frames.len(), 2);
    assert_eq!(tsp_frames[0].region, Some(SurfaceRegion::Main));
    assert_eq!(tsp_frames[1].region, Some(SurfaceRegion::Dock));
    for frame in &tsp_frames {
        let wire = encode_tsp_frame(frame).expect("encode_tsp_frame");
        assert!(wire.starts_with("\x1b_tsp;frame;"));
        assert!(wire.ends_with("\x1b\\"));
        // Verify inner JSON payload has zero injected raw ESC bytes!
        let inner = &wire["\x1b_tsp;frame;".len()..wire.len() - 2];
        assert!(!inner.contains('\x1b') && !inner.contains('\x07'));
        let decoded = decode_tsp_frame(&wire).expect("decode_tsp_frame");
        assert_eq!(&decoded, frame);
    }

    // =========================================================================
    // Part D: `oms-frontend-acp` JSON-RPC 2.0 `initialize` -> `session/new` -> `session/prompt`
    // =========================================================================
    let (client_to_server, server_from_client) = tokio::io::duplex(64 * 1024);
    let (server_to_client, client_from_server) = tokio::io::duplex(64 * 1024);

    let acp_backend = Arc::new(InMemoryAcpBackend::new());
    let mut acp_server = AcpServer::new(acp_backend);
    let acp_task = tokio::spawn(async move {
        acp_server
            .serve(BufReader::new(server_from_client), server_to_client)
            .await
            .expect("AcpServer::serve");
    });

    let mut acp_in = client_to_server;
    let mut acp_out = BufReader::new(client_from_server);

    // 1. `initialize`
    send_acp_req(
        &mut acp_in,
        1,
        "initialize",
        json!({
            "protocolVersion": ACP_PROTOCOL_VERSION,
            "clientCapabilities": { "fs": { "readTextFile": true, "writeTextFile": false }, "terminal": false },
            "clientInfo": { "name": "oms-phase2-e2e", "version": "0.1.0" }
        }),
    )
    .await;
    let mut line = String::new();
    acp_out.read_line(&mut line).await.unwrap();
    let init_resp: JsonRpcResponse = serde_json::from_str(line.trim()).expect("init JSON-RPC");
    assert!(init_resp.error.is_none());
    assert_eq!(
        init_resp.result.as_ref().unwrap()["protocolVersion"],
        ACP_PROTOCOL_VERSION
    );

    // 2. `session/new`
    send_acp_req(
        &mut acp_in,
        2,
        "session/new",
        json!({ "cwd": "/workspace/oms-next", "model": "claude-sonnet-4-5" }),
    )
    .await;
    line.clear();
    acp_out.read_line(&mut line).await.unwrap();
    let new_resp: JsonRpcResponse =
        serde_json::from_str(line.trim()).expect("session/new JSON-RPC");
    assert!(new_resp.error.is_none());
    let acp_session_id = new_resp.result.as_ref().unwrap()["sessionId"]
        .as_str()
        .expect("sessionId")
        .to_owned();

    // 3. `session/prompt` (streams `session/update` notifications followed by `PromptResult` response!)
    send_acp_req(
        &mut acp_in,
        3,
        "session/prompt",
        json!({
            "sessionId": acp_session_id,
            "prompt": [{ "type": "text", "text": "Hello ACP Phase 2!" }]
        }),
    )
    .await;

    let mut update_notifications: Vec<Value> = Vec::new();
    let prompt_resp: JsonRpcResponse = loop {
        line.clear();
        let n = acp_out.read_line(&mut line).await.unwrap();
        assert!(n > 0, "unexpected EOF waiting for session/prompt response");
        let parsed: Value =
            serde_json::from_str(line.trim()).expect("every ACP stdout line must be pure JSON-RPC");
        if parsed.get("id").is_some() {
            break serde_json::from_value(parsed).unwrap();
        }
        assert_eq!(parsed["method"], "session/update");
        update_notifications.push(parsed);
    };

    assert!(prompt_resp.error.is_none());
    assert_eq!(
        prompt_resp.result.as_ref().unwrap()["stopReason"],
        "end_turn"
    );
    assert!(
        update_notifications.iter().any(|n| {
            n["params"]["update"]["sessionUpdate"] == "agent_message_chunk"
                && n["params"]["update"]["content"]["text"]
                    .as_str()
                    .unwrap_or("")
                    .contains("Hello ACP Phase 2!")
        }),
        "expected agent_message_chunk notification containing prompt echo, got: {update_notifications:?}"
    );

    drop(acp_in);
    acp_task.await.unwrap();
}

async fn send_acp_req<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    id: i64,
    method: &str,
    params: Value,
) {
    let req = JsonRpcRequest {
        jsonrpc: "2.0".to_owned(),
        id: Some(JsonRpcId::Number(id)),
        method: method.to_owned(),
        params,
    };
    let mut line = serde_json::to_string(&req).unwrap();
    line.push('\n');
    writer.write_all(line.as_bytes()).await.unwrap();
    writer.flush().await.unwrap();
}
