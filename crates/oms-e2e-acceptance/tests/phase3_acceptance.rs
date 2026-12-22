//! Master Phase 3 End-to-End Acceptance Suite for OMS v2 (`oms-next`),
//! verifying RFC-0001 v5 (§4.3, §4.4 Slot 4, §5, §7 Phase 3) across all 22 repositories.
//!
//! # Test Matrix
//! 1. `phase3_scenario_01_cli_build_profile_enforces_tcb_opt_in_and_emits_signed_attestation`
//! 2. `phase3_scenario_02_distributed_2pc_session_move_cli_fences_source_and_resumes_on_dest`
//! 3. `phase3_scenario_03_oci_v2_registry_pull_and_legacy_claude_marketplace_quarantine_cli`
//! 4. `phase3_scenario_04_signed_dev_store_installs_and_runs_confined_phase3_packs_e2e`
//! 5. `phase3_scenario_05_governed_board_dibs_halt_and_beads_dag_through_confined_runtime`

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
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use oms_contracts::{
    AuthorizationDomain, BranchId, CapabilitySpec, ContentBlock, DeliveryState, EngineId,
    ExecutionContextScope, ExecutionOwner, JournalEntry, LeaseEpoch, LogicalCallId, MessageRole,
    ModuleManifest, ProjectionConstraints, ProviderCallId, ProviderEvent, ProviderFinishReason,
    ProviderRequestPlan, ProviderTurnResult, ResourceHandleId, SchedulingClass, SessionId,
    StorageFence, StoreTrustRootId, TokenUsage, ToolCallSpec, ToolOutcome, TrustClass, TurnId,
};
use oms_memory_local::LocalMemorySystem;
use oms_move_kernel::{MoveTxId, NodeId};
use oms_profile_builder::{
    PROFILE_SCHEMA_VERSION, ProfileModuleSpec, ProfileSpec, ProfileTransport,
    RegistrationAdapterKind, TCB_OPT_IN_SCHEMA_VERSION, TcbApprovalEntry, TcbBuildAttestation,
    TcbOptInManifest, sha256_hex,
};
use oms_runtime::{
    AutoApproveTrustedChannel, SessionCoordinator, SessionCoordinatorConfig, ToolBackend, ToolHost,
    ToolRegistry,
};
use oms_sdk::{Provider, SdkError, SessionStore};
use oms_security_runtime::{BrokeredRoot, ConfinedFsCapBroker, LiveEpochFence};
use oms_storage_sqlite::{
    MoveState, SessionMoveError, SqliteSessionStore, TwoPhaseMoveCoordinator,
    prepare_source_move_out,
};
use oms_store::{
    HostGrantStore, OCI_IMAGE_MANIFEST_MEDIA_TYPE, OMS_MODULE_CONFIG_MEDIA_TYPE,
    OMS_MODULE_LAYER_MEDIA_TYPE, OciModuleBundle, StoreKeypair, StoreManager, TrustedStoreRoot,
    build_oci_module_bundle, package_module_tar_gz, project_context_scope,
};
use oms_tool_board::{AgentCredentials, BEADS_TOOL_ID, BOARD_TOOL_ID};
use oms_tool_desktop::{DESKTOP_ACT_TOOL_ID, DESKTOP_OBSERVE_TOOL_ID};
use oms_tool_re_disasm::DISASM_TOOL_ID;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::{mpsc, watch},
};

// ============================================================================
// Shared Workspace, CLI, Scripted Provider & Binary Synthesis Helpers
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

fn run_oms_cmd(oms_bin: &Path, args: &[&str]) -> std::process::Output {
    Command::new(oms_bin)
        .args(args)
        .output()
        .expect("failed to execute oms CLI binary")
}

fn write_secret_file_0600(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create secret parent dir");
    }
    std::fs::write(path, contents).expect("write secret file");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .expect("chmod 0600 secret file");
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_797_627_034, |duration| duration.as_secs())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

struct ScriptedProvider {
    turns: Mutex<VecDeque<ProviderTurnResult>>,
    observed_plans: Mutex<Vec<ProviderRequestPlan>>,
}

impl ScriptedProvider {
    fn new(turns: Vec<ProviderTurnResult>) -> Self {
        Self {
            turns: Mutex::new(turns.into()),
            observed_plans: Mutex::new(Vec::new()),
        }
    }

    fn captured_plans(&self) -> Vec<ProviderRequestPlan> {
        self.observed_plans.lock().unwrap().clone()
    }
}

#[async_trait]
impl Provider for ScriptedProvider {
    fn provider_id(&self) -> &'static str {
        "phase3-scripted-provider"
    }

    async fn projection_constraints(
        &self,
        _plan: &ProviderRequestPlan,
    ) -> Result<ProjectionConstraints, SdkError> {
        Ok(ProjectionConstraints::default())
    }

    async fn stream_turn(
        &self,
        plan: ProviderRequestPlan,
        event_tx: mpsc::Sender<ProviderEvent>,
    ) -> Result<ProviderTurnResult, SdkError> {
        self.observed_plans.lock().unwrap().push(plan);
        let turn =
            self.turns.lock().unwrap().pop_front().ok_or_else(|| {
                SdkError::Internal("scripted provider turns exhausted".to_owned())
            })?;

        let _ = event_tx
            .send(ProviderEvent::RequestAcknowledged {
                response_id: turn.response_id.clone(),
                acknowledged_at_unix_ms: 1_797_627_034_000,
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

fn make_tool_spec(
    call_num: u64,
    provider_call_id: &str,
    tool_name: &str,
    _scheduling_class: SchedulingClass,
    arguments_json: Value,
) -> ToolCallSpec {
    ToolCallSpec {
        logical_call_id: LogicalCallId::new(call_num),
        provider_call_id: Some(ProviderCallId::new(provider_call_id).unwrap()),
        provider_item_id: None,
        tool_name: tool_name.to_owned(),
        arguments_json,
        execution_owner: ExecutionOwner::Host,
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
            input_tokens: 32,
            output_tokens: 16,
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
            input_tokens: 24,
            output_tokens: 12,
            cached_input_tokens: 0,
            reasoning_tokens: 0,
        },
    }
}

/// Spawn a live loopback OCI Distribution Spec v2 HTTP server serving `bundle`.
async fn spawn_local_oci_v2_registry(
    bundle: Arc<OciModuleBundle>,
) -> (String, watch::Sender<bool>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback OCI v2 HTTP registry");
    let addr = listener.local_addr().expect("local_addr");
    let host_port = addr.to_string();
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
            let served = Arc::clone(&bundle);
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
                    .split('?')
                    .next()
                    .unwrap_or("/");

                let expected_manifest_path = format!(
                    "/v2/{}/manifests/sha256:{}",
                    served.repository,
                    served.manifest_digest.as_hex()
                );
                let expected_config_path = format!(
                    "/v2/{}/blobs/sha256:{}",
                    served.repository,
                    served.config_digest.as_hex()
                );
                let expected_layer_path = format!(
                    "/v2/{}/blobs/sha256:{}",
                    served.repository,
                    served.layer_digest.as_hex()
                );

                let response: Option<(&str, &[u8], String)> = if raw_path == "/v2/" {
                    Some(("application/json", b"{}", String::new()))
                } else if raw_path == expected_manifest_path {
                    Some((
                        OCI_IMAGE_MANIFEST_MEDIA_TYPE,
                        served.manifest_bytes.as_slice(),
                        format!(
                            "Docker-Content-Digest: sha256:{}\r\n",
                            served.manifest_digest.as_hex()
                        ),
                    ))
                } else if raw_path == expected_config_path {
                    Some((
                        OMS_MODULE_CONFIG_MEDIA_TYPE,
                        served.config_bytes.as_slice(),
                        format!(
                            "Docker-Content-Digest: sha256:{}\r\n",
                            served.config_digest.as_hex()
                        ),
                    ))
                } else if raw_path == expected_layer_path {
                    Some((
                        OMS_MODULE_LAYER_MEDIA_TYPE,
                        served.layer_bytes.as_slice(),
                        format!(
                            "Docker-Content-Digest: sha256:{}\r\n",
                            served.layer_digest.as_hex()
                        ),
                    ))
                } else {
                    None
                };

                if let Some((content_type, body, extra_hdr)) = response {
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nDocker-Distribution-Api-Version: registry/2.0\r\nContent-Type: {content_type}\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = socket.write_all(header.as_bytes()).await;
                    let _ = socket.write_all(body).await;
                    let _ = socket.shutdown().await;
                    return;
                }

                let not_found = b"HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: 45\r\nConnection: close\r\n\r\n{\"errors\":[{\"code\":\"MANIFEST_UNKNOWN\"}]}     ";
                let _ = socket.write_all(not_found).await;
                let _ = socket.shutdown().await;
            });
        }
    });

    (host_port, shutdown_tx, handle)
}

/// Synthesize a valid zero-unsafe `x86_64` ELF64 binary with `.text`, `.rodata`, `.symtab`,
/// `.strtab`, and `.shstrtab` sections for reverse-engineering E2E verification.
fn build_synthetic_elf64_x86_64() -> Vec<u8> {
    let mut text_code: Vec<u8> = Vec::new();
    // main @ 0x401000: push rbp; mov rbp, rsp; call 0x401010; xor eax, eax; pop rbp; ret
    text_code.push(0x55);
    text_code.extend_from_slice(&[0x48, 0x89, 0xe5]);
    text_code.extend_from_slice(&[0xe8, 0x07, 0x00, 0x00, 0x00]);
    text_code.extend_from_slice(&[0x31, 0xc0, 0x5d, 0xc3]);
    text_code.extend_from_slice(&[0x90, 0x90, 0x90]);
    // phase3_helper @ 0x401010: push rbp; mov rbp, rsp; pop rbp; ret
    text_code.extend_from_slice(&[0x55, 0x48, 0x89, 0xe5, 0x5d, 0xc3]);

    let rodata = b"OMS_PHASE3_ELF64_MAGIC\0verus_confined_disasm_ok\0".to_vec();
    let strtab = b"\0main\0phase3_helper\0".to_vec();
    let main_str_off: u32 = 1;
    let helper_str_off: u32 = 6;

    let mut symtab = vec![0u8; 24];
    // entry 1: main (STB_GLOBAL | STT_FUNC = 0x12, section 1)
    symtab.extend_from_slice(&main_str_off.to_le_bytes());
    symtab.push(0x12);
    symtab.push(0);
    symtab.extend_from_slice(&1u16.to_le_bytes());
    symtab.extend_from_slice(&0x40_1000u64.to_le_bytes());
    symtab.extend_from_slice(&13u64.to_le_bytes());
    // entry 2: phase3_helper (STB_LOCAL | STT_FUNC = 0x02, section 1)
    symtab.extend_from_slice(&helper_str_off.to_le_bytes());
    symtab.push(0x02);
    symtab.push(0);
    symtab.extend_from_slice(&1u16.to_le_bytes());
    symtab.extend_from_slice(&0x40_1010u64.to_le_bytes());
    symtab.extend_from_slice(&6u64.to_le_bytes());

    let shstrtab = b"\0.text\0.rodata\0.symtab\0.strtab\0.shstrtab\0".to_vec();
    let mut img = vec![0u8; 0x80];
    let text_off = img.len();
    img.extend_from_slice(&text_code);
    while !img.len().is_multiple_of(16) {
        img.push(0);
    }
    let rodata_off = img.len();
    img.extend_from_slice(&rodata);
    while !img.len().is_multiple_of(8) {
        img.push(0);
    }
    let symtab_off = img.len();
    img.extend_from_slice(&symtab);
    let strtab_off = img.len();
    img.extend_from_slice(&strtab);
    let shstrtab_off = img.len();
    img.extend_from_slice(&shstrtab);
    while !img.len().is_multiple_of(8) {
        img.push(0);
    }
    let shoff = img.len();

    let push_shdr = |buf: &mut Vec<u8>,
                     name: u32,
                     sh_type: u32,
                     flags: u64,
                     addr: u64,
                     offset: u64,
                     size: u64,
                     link: u32,
                     info: u32,
                     align: u64,
                     entsize: u64| {
        buf.extend_from_slice(&name.to_le_bytes());
        buf.extend_from_slice(&sh_type.to_le_bytes());
        buf.extend_from_slice(&flags.to_le_bytes());
        buf.extend_from_slice(&addr.to_le_bytes());
        buf.extend_from_slice(&offset.to_le_bytes());
        buf.extend_from_slice(&size.to_le_bytes());
        buf.extend_from_slice(&link.to_le_bytes());
        buf.extend_from_slice(&info.to_le_bytes());
        buf.extend_from_slice(&align.to_le_bytes());
        buf.extend_from_slice(&entsize.to_le_bytes());
    };

    push_shdr(&mut img, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    push_shdr(
        &mut img,
        1,
        1,
        0x6,
        0x40_1000,
        text_off as u64,
        text_code.len() as u64,
        0,
        0,
        16,
        0,
    );
    push_shdr(
        &mut img,
        7,
        1,
        0x2,
        0x40_2000,
        rodata_off as u64,
        rodata.len() as u64,
        0,
        0,
        8,
        0,
    );
    push_shdr(
        &mut img,
        15,
        2,
        0,
        0,
        symtab_off as u64,
        symtab.len() as u64,
        4,
        2,
        8,
        24,
    );
    push_shdr(
        &mut img,
        23,
        3,
        0,
        0,
        strtab_off as u64,
        strtab.len() as u64,
        0,
        0,
        1,
        0,
    );
    push_shdr(
        &mut img,
        31,
        3,
        0,
        0,
        shstrtab_off as u64,
        shstrtab.len() as u64,
        0,
        0,
        1,
        0,
    );

    img[0..4].copy_from_slice(b"\x7fELF");
    img[4] = 2; // ELFCLASS64
    img[5] = 1; // ELFDATA2LSB
    img[6] = 1; // EV_CURRENT
    img[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    img[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    img[20..24].copy_from_slice(&1u32.to_le_bytes());
    img[24..32].copy_from_slice(&0x40_1000u64.to_le_bytes());
    img[32..40].copy_from_slice(&64u64.to_le_bytes());
    img[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
    img[52..54].copy_from_slice(&64u16.to_le_bytes());
    img[54..56].copy_from_slice(&56u16.to_le_bytes());
    img[56..58].copy_from_slice(&1u16.to_le_bytes());
    img[58..60].copy_from_slice(&64u16.to_le_bytes());
    img[60..62].copy_from_slice(&6u16.to_le_bytes());
    img[62..64].copy_from_slice(&5u16.to_le_bytes());

    img[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    img[68..72].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    img[72..80].copy_from_slice(&(text_off as u64).to_le_bytes());
    img[80..88].copy_from_slice(&0x40_1000u64.to_le_bytes());
    img[88..96].copy_from_slice(&0x40_1000u64.to_le_bytes());
    img[96..104].copy_from_slice(&(text_code.len() as u64).to_le_bytes());
    img[104..112].copy_from_slice(&(text_code.len() as u64).to_le_bytes());
    img[112..120].copy_from_slice(&0x1000u64.to_le_bytes());

    img
}

// ============================================================================
// SCENARIO 1: `oms build --profile` TCB Opt-In Enforcement & Ed25519 Attestation
// ============================================================================

#[test]
fn phase3_scenario_01_cli_build_profile_enforces_tcb_opt_in_and_emits_signed_attestation() {
    let oms_bin = ensure_oms_cli_binary();
    let root = workspace_root_dir();
    let engine_ws = root.join("oms-engine");
    let contracts_ws = root.join("oms-contracts");
    let provider_openai_dir = root.join("oms-provider-openai");
    let middleware_core_dir = root.join("oms-middleware-core");
    let (_, tool_files_bin) = ensure_oms_tool_files_binary();

    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Compute canonical RFC 6962 Merkle SHA-256 digests & safety audits via `oms build compute-tcb-digest`
    //    and `oms build --compute-tcb-digest`.
    let digest_openai_out = run_oms_cmd(
        &oms_bin,
        &[
            "build",
            "compute-tcb-digest",
            "--crate-dir",
            provider_openai_dir.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        digest_openai_out.status.success(),
        "compute-tcb-digest failed: {}",
        String::from_utf8_lossy(&digest_openai_out.stderr)
    );
    let openai_audit: Value =
        serde_json::from_slice(&digest_openai_out.stdout).expect("openai TCB audit JSON");
    assert_eq!(openai_audit["crate_name"], "oms-provider-openai");
    assert_eq!(openai_audit["forbids_unsafe"], true);
    assert_eq!(openai_audit["has_build_rs"], false);
    assert_eq!(openai_audit["is_strictly_safe_rust"], true);
    let openai_tree_sha = openai_audit["tree_sha256"]
        .as_str()
        .expect("tree_sha256")
        .to_owned();

    let digest_mw_out = run_oms_cmd(
        &oms_bin,
        &[
            "build",
            "--compute-tcb-digest",
            middleware_core_dir.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        digest_mw_out.status.success(),
        "--compute-tcb-digest failed: {}",
        String::from_utf8_lossy(&digest_mw_out.stderr)
    );
    let mw_audit: Value = serde_json::from_slice(&digest_mw_out.stdout).expect("mw TCB audit JSON");
    assert_eq!(mw_audit["crate_name"], "oms-middleware-core");
    assert_eq!(mw_audit["forbids_unsafe"], true);
    assert_eq!(mw_audit["is_strictly_safe_rust"], true);
    let mw_tree_sha = mw_audit["tree_sha256"]
        .as_str()
        .expect("mw tree_sha256")
        .to_owned();

    let tool_files_bytes = std::fs::read(&tool_files_bin).expect("read oms-tool-files binary");
    let tool_files_sha = sha256_hex(&tool_files_bytes);

    // 2. Author `oms-profile.toml` linking two `TrustedStatic` crates + one bundled `ConfinedNative` binary.
    let profile_spec = ProfileSpec {
        profile_schema_version: PROFILE_SCHEMA_VERSION.to_owned(),
        profile_name: "phase3-e2e-hardened".to_owned(),
        binary_name: "oms-phase3-custom".to_owned(),
        engine_workspace_path: engine_ws,
        contracts_workspace_path: contracts_ws,
        link_oms_runtime: true,
        providers: vec![ProfileModuleSpec {
            module_id: "oms/provider-openai".to_owned(),
            crate_name: Some("oms-provider-openai".to_owned()),
            rust_constructor_expr: None,
            registration_adapter: RegistrationAdapterKind::ProviderTrait,
            source_path: provider_openai_dir,
            transport: ProfileTransport::TrustedStatic,
            expected_tree_sha256: openai_tree_sha.clone(),
        }],
        memory: None,
        observers: Vec::new(),
        tools: vec![ProfileModuleSpec {
            module_id: "oms/tool-files".to_owned(),
            crate_name: None,
            rust_constructor_expr: None,
            registration_adapter: RegistrationAdapterKind::ConfinedNativeBundle,
            source_path: tool_files_bin,
            transport: ProfileTransport::ConfinedNative,
            expected_tree_sha256: tool_files_sha.clone(),
        }],
        middlewares: vec![ProfileModuleSpec {
            module_id: "oms/middleware-core".to_owned(),
            crate_name: Some("oms-middleware-core".to_owned()),
            rust_constructor_expr: None,
            registration_adapter: RegistrationAdapterKind::MiddlewareTrait,
            source_path: middleware_core_dir,
            transport: ProfileTransport::TrustedStatic,
            expected_tree_sha256: mw_tree_sha.clone(),
        }],
        frontends: Vec::new(),
    };

    let profile_toml_path = tmp.path().join("oms-profile.toml");
    std::fs::write(
        &profile_toml_path,
        profile_spec.to_toml_string().expect("serialize profile"),
    )
    .unwrap();

    // 3a. Invoking `oms build --profile ...` WITHOUT `--tcb-opt-in` MUST fail closed (non-zero exit)!
    let unapproved_out_dir = tmp.path().join("out-missing-opt-in");
    let fail_no_opt_in = run_oms_cmd(
        &oms_bin,
        &[
            "build",
            "--profile",
            profile_toml_path.to_str().unwrap(),
            "--output-dir",
            unapproved_out_dir.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        !fail_no_opt_in.status.success(),
        "oms build without tcb-opt-in.toml MUST fail closed"
    );
    assert!(
        !unapproved_out_dir.join("Cargo.toml").exists(),
        "fail-closed build must emit zero crate files"
    );

    // 3b. Invoking `oms build --profile ...` WITH an incomplete `tcb-opt-in.toml` (missing middleware opt-in)
    //     MUST also fail closed!
    let partial_opt_in = TcbOptInManifest {
        opt_in_schema_version: TCB_OPT_IN_SCHEMA_VERSION.to_owned(),
        profile_name: "phase3-e2e-hardened".to_owned(),
        approved_by: "secops@oms.local".to_owned(),
        approved_modules: vec![TcbApprovalEntry {
            profile_name: Some("phase3-e2e-hardened".to_owned()),
            module_id: "oms/provider-openai".to_owned(),
            crate_name: "oms-provider-openai".to_owned(),
            approved_tree_sha256: openai_tree_sha.clone(),
            allow_build_script: false,
            build_script_sha256: None,
            allow_unsafe_in_tcb: false,
            allow_proc_macro: false,
            approved_constructor_expr: None,
            justification: Some("Audited OpenAI provider".to_owned()),
        }],
    };
    let partial_opt_in_path = tmp.path().join("partial-tcb-opt-in.toml");
    std::fs::write(
        &partial_opt_in_path,
        partial_opt_in.to_toml_string().unwrap(),
    )
    .unwrap();

    let partial_out_dir = tmp.path().join("out-partial-opt-in");
    let fail_partial = run_oms_cmd(
        &oms_bin,
        &[
            "build",
            "--profile",
            profile_toml_path.to_str().unwrap(),
            "--tcb-opt-in",
            partial_opt_in_path.to_str().unwrap(),
            "--output-dir",
            partial_out_dir.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        !fail_partial.status.success(),
        "oms build with incomplete tcb-opt-in.toml MUST fail closed"
    );

    // 4. Author complete Merkle SHA-256 `tcb-opt-in.toml` + 32-byte Ed25519 signing key (`0o600`),
    //    and invoke `oms build --profile ...`!
    let full_opt_in = TcbOptInManifest {
        opt_in_schema_version: TCB_OPT_IN_SCHEMA_VERSION.to_owned(),
        profile_name: "phase3-e2e-hardened".to_owned(),
        approved_by: "secops@oms.local".to_owned(),
        approved_modules: vec![
            TcbApprovalEntry {
                profile_name: Some("phase3-e2e-hardened".to_owned()),
                module_id: "oms/provider-openai".to_owned(),
                crate_name: "oms-provider-openai".to_owned(),
                approved_tree_sha256: openai_tree_sha.clone(),
                allow_build_script: false,
                build_script_sha256: None,
                allow_unsafe_in_tcb: false,
                allow_proc_macro: false,
                approved_constructor_expr: None,
                justification: Some("Audited OpenAI provider".to_owned()),
            },
            TcbApprovalEntry {
                profile_name: Some("phase3-e2e-hardened".to_owned()),
                module_id: "oms/middleware-core".to_owned(),
                crate_name: "oms-middleware-core".to_owned(),
                approved_tree_sha256: mw_tree_sha.clone(),
                allow_build_script: false,
                build_script_sha256: None,
                allow_unsafe_in_tcb: false,
                allow_proc_macro: false,
                approved_constructor_expr: None,
                justification: Some("Audited Middleware Core".to_owned()),
            },
        ],
    };
    let full_opt_in_path = tmp.path().join("tcb-opt-in.toml");
    std::fs::write(&full_opt_in_path, full_opt_in.to_toml_string().unwrap()).unwrap();

    let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let verifying_key = signing_key.verifying_key();
    let key_file_path = tmp.path().join("profile-attestation.key");
    write_secret_file_0600(
        &key_file_path,
        &format!("{}\n", hex::encode(signing_key.to_bytes())),
    );

    let assembled_dir = tmp.path().join("assembled-profile");
    let ok_build = run_oms_cmd(
        &oms_bin,
        &[
            "build",
            "--profile",
            profile_toml_path.to_str().unwrap(),
            "--tcb-opt-in",
            full_opt_in_path.to_str().unwrap(),
            "--output-dir",
            assembled_dir.to_str().unwrap(),
            "--signing-key-file",
            key_file_path.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        ok_build.status.success(),
        "oms build with valid tcb-opt-in.toml failed: {}",
        String::from_utf8_lossy(&ok_build.stderr)
    );
    let build_json: Value = serde_json::from_slice(&ok_build.stdout).expect("oms build JSON");
    assert_eq!(build_json["profile_name"], "phase3-e2e-hardened");
    assert_eq!(build_json["binary_name"], "oms-phase3-custom");
    assert_eq!(build_json["signed"], true);
    assert_eq!(build_json["static_tcb_crates_count"], 2);
    assert_eq!(build_json["bundled_confined_artifacts_count"], 1);
    assert_eq!(
        build_json["signer_public_key_hex"].as_str(),
        Some(hex::encode(verifying_key.to_bytes()).as_str())
    );

    // 5. Inspect emitted `Cargo.toml`, `#![forbid(unsafe_code)]` `src/main.rs`, read-only bundled
    //    confined artifact, and cryptographically verify `TCB_BUILD_ATTESTATION.json`!
    let cargo_toml = std::fs::read_to_string(assembled_dir.join("Cargo.toml")).unwrap();
    assert!(cargo_toml.contains("name = \"oms-phase3-custom\""));
    assert!(cargo_toml.contains("oms-provider-openai = { path ="));
    assert!(cargo_toml.contains("oms-middleware-core = { path ="));
    assert!(cargo_toml.contains("oms-runtime = { path ="));

    let main_rs = std::fs::read_to_string(assembled_dir.join("src/main.rs")).unwrap();
    assert!(
        main_rs.contains("#![forbid(unsafe_code)]"),
        "generated src/main.rs MUST enforce #![forbid(unsafe_code)]"
    );
    assert!(main_rs.contains("use oms_provider_openai as _;"));
    assert!(main_rs.contains("use oms_middleware_core as _;"));

    let att_raw =
        std::fs::read_to_string(assembled_dir.join("TCB_BUILD_ATTESTATION.json")).unwrap();
    let attestation = TcbBuildAttestation::from_json_str(&att_raw).expect("parse attestation");
    attestation
        .verify(Some(&verifying_key))
        .expect("Ed25519 signature + canonical SHA-256 self-digest on TCB_BUILD_ATTESTATION.json must verify");
    assert_eq!(attestation.static_tcb_crates.len(), 2);
    assert_eq!(attestation.bundled_confined_artifacts.len(), 1);
    assert_eq!(
        attestation.bundled_confined_artifacts[0].sha256,
        tool_files_sha
    );
}

// ============================================================================
// SCENARIO 2: Distributed 2PC Session Move via CLI Fences Source & Resumes Dest
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn phase3_scenario_02_distributed_2pc_session_move_cli_fences_source_and_resumes_on_dest() {
    let oms_bin = ensure_oms_cli_binary();
    let tmp = tempfile::tempdir().expect("tempdir");

    let source_db_path = tmp.path().join("source.sqlite");
    let dest_db_path = tmp.path().join("dest.sqlite");
    let coord_db_path = tmp.path().join("coordinator.sqlite");
    let memory_db_path = tmp.path().join("memory.sqlite");

    let session_id = SessionId::new(42);
    let branch_id = BranchId::initial();
    let source_writer = EngineId::new(101);
    let dest_writer = EngineId::new(202);
    let context_scope = ExecutionContextScope::Session {
        session_id,
        branch_id,
    };

    // 1. Run Turn 1 of a real durable `SessionCoordinator` on `source.sqlite` with frozen
    //    `LocalMemorySystem` `InjectionReceipt`s and canonical transcript persistence.
    let memory = Arc::new(LocalMemorySystem::open(&memory_db_path).expect("open memory.sqlite"));
    memory
        .add_note(
            &context_scope,
            "phase3_move_note",
            "Verus oms-move-kernel guarantees single active node across 2PC moves",
        )
        .expect("seed memory note");

    let source_store = SqliteSessionStore::open(&source_db_path).expect("open source.sqlite");
    let provider_node1 = Arc::new(ScriptedProvider::new(vec![make_text_turn(
        "resp_turn1_src",
        "Turn 1 committed on source node 1 with frozen memory receipt.",
    )]));

    let mut cfg_src =
        SessionCoordinatorConfig::new(source_writer, session_id, branch_id, "gpt-5-codex");
    cfg_src.context_scope = context_scope.clone();

    let mut coord_src = SessionCoordinator::builder(cfg_src, source_store.clone(), provider_node1)
        .with_local_memory(Arc::clone(&memory))
        .with_approval_channel(Arc::new(AutoApproveTrustedChannel))
        .create_session()
        .await
        .expect("create session on source.sqlite");

    let turn1 = coord_src
        .run_turn("Establish Turn 1 checkpoint before distributed 2PC session move.")
        .await
        .expect("run Turn 1 on source.sqlite");
    assert_eq!(turn1.turn_id, TurnId::new(1));
    assert_eq!(turn1.frozen_receipts.len(), 1);
    assert_eq!(
        turn1.frozen_receipts[0].delivery_state,
        DeliveryState::CanonicallyAdopted
    );
    let turn1_receipt_id = turn1.frozen_receipts[0].injection_id.clone();
    drop(coord_src);

    let pre_move_src_header = source_store
        .load_header(session_id)
        .await
        .unwrap()
        .expect("source header after Turn 1");
    let pre_move_rev = pre_move_src_header.revision;
    assert!(pre_move_rev >= 3);

    // 2. Invoke the real `oms session move` CLI to transfer session 42 from `source.sqlite`
    //    to `dest.sqlite` via Verus-verified 2PC!
    let move_out = run_oms_cmd(
        &oms_bin,
        &[
            "session",
            "move",
            "--source-db",
            source_db_path.to_str().unwrap(),
            "--dest-db",
            dest_db_path.to_str().unwrap(),
            "--coordinator-db",
            coord_db_path.to_str().unwrap(),
            "--session-id",
            "42",
            "--tx-id",
            "9001",
            "--source-node-id",
            "1",
            "--dest-node-id",
            "2",
            "--new-writer-id",
            "202",
            "--json",
        ],
    );
    assert!(
        move_out.status.success(),
        "oms session move failed: {}",
        String::from_utf8_lossy(&move_out.stderr)
    );
    let move_json: Value = serde_json::from_slice(&move_out.stdout).expect("session move JSON");
    assert_eq!(move_json["tx_id"], 9001);
    assert_eq!(move_json["session_id"], 42);
    assert_eq!(move_json["committed_revision"], pre_move_rev);
    assert_eq!(move_json["coordinator_decision"], "Commit");
    assert_eq!(move_json["source_move_state"], "MovedOut");
    assert_eq!(move_json["dest_move_state"], "Active");
    assert_eq!(move_json["dest_lease_holder"], 202);
    assert_eq!(
        move_json["snapshot_digest_hex"]
            .as_str()
            .expect("digest hex")
            .len(),
        64
    );

    // 3. Verify `oms session recover-move` is idempotent on committed `tx_id = 9001`, AND also
    //    recovers an interrupted `Pending` move (`tx_id = 9002`, `session_id = 43`) via conservative abort!
    let recover_committed = run_oms_cmd(
        &oms_bin,
        &[
            "session",
            "recover-move",
            "--source-db",
            source_db_path.to_str().unwrap(),
            "--dest-db",
            dest_db_path.to_str().unwrap(),
            "--coordinator-db",
            coord_db_path.to_str().unwrap(),
            "--tx-id",
            "9001",
            "--json",
        ],
    );
    assert!(
        recover_committed.status.success(),
        "recover-move on committed tx failed: {}",
        String::from_utf8_lossy(&recover_committed.stderr)
    );
    let rec_commit_json: Value =
        serde_json::from_slice(&recover_committed.stdout).expect("recover-move JSON");
    assert_eq!(rec_commit_json["outcome"], "rolled_forward_commit");
    assert_eq!(rec_commit_json["source_move_state"], "MovedOut");
    assert_eq!(rec_commit_json["dest_move_state"], "Active");

    // Create a second session (43) on `source.sqlite`, freeze it in Phase 1a (`PreparingMove`) without
    // coordinator Commit, and prove `oms session recover-move` conservatively aborts back to source!
    let sid_pending = SessionId::new(43);
    let mut header_43 = pre_move_src_header.clone();
    header_43.session_id = sid_pending;
    header_43.revision = 0;
    header_43.lease_holder = source_writer;
    header_43.lease_epoch = LeaseEpoch::initial();
    source_store
        .create_session(header_43, source_writer, LeaseEpoch::initial())
        .expect("create session 43");
    let prepared_43 = prepare_source_move_out(
        &source_store,
        MoveTxId::new(9002),
        sid_pending,
        NodeId::new(1),
        NodeId::new(2),
    )
    .expect("prepare_source_move_out 43");
    let coord_handle = TwoPhaseMoveCoordinator::open(&coord_db_path).unwrap();
    coord_handle
        .register_pending_move(&prepared_43)
        .expect("register pending tx 9002");
    drop(coord_handle);

    let recover_pending = run_oms_cmd(
        &oms_bin,
        &[
            "session",
            "recover-move",
            "--source-db",
            source_db_path.to_str().unwrap(),
            "--dest-db",
            dest_db_path.to_str().unwrap(),
            "--coordinator-db",
            coord_db_path.to_str().unwrap(),
            "--tx-id",
            "9002",
            "--fallback-writer-id",
            "303",
            "--json",
        ],
    );
    assert!(
        recover_pending.status.success(),
        "recover-move on pending tx failed: {}",
        String::from_utf8_lossy(&recover_pending.stderr)
    );
    let rec_abort_json: Value =
        serde_json::from_slice(&recover_pending.stdout).expect("recover pending JSON");
    assert_eq!(rec_abort_json["outcome"], "aborted_back_to_source");
    assert_eq!(rec_abort_json["source_move_state"], "Active");
    assert_eq!(rec_abort_json["active_lease_holder"], 303);
    assert!(
        rec_abort_json["active_lease_epoch"].as_u64().unwrap() > 1,
        "conservative abort must bump source lease_epoch to fence pre-move writers"
    );

    // 4. Verify `source.sqlite` session 42 is permanently `MoveState::MovedOut` and blocks
    //    ANY stale writer mutation or lease takeover (split-brain protection)!
    assert_eq!(
        source_store.move_state(session_id).unwrap(),
        MoveState::MovedOut
    );
    let stale_fence = StorageFence {
        session_id,
        branch_id,
        expected_rev: pre_move_rev,
        writer_id: source_writer,
        expected_lease_epoch: pre_move_src_header.lease_epoch,
    };
    let kernel_fence_err = source_store
        .validate_fenced_mutation(&stale_fence)
        .expect_err("MovedOut source node MUST reject fenced writes");
    assert!(matches!(
        kernel_fence_err,
        SessionMoveError::SessionMoveBlocksMutation {
            move_state: MoveState::MovedOut,
            ..
        }
    ));

    let bogus_journal = JournalEntry {
        journal_seq: 999,
        session_id,
        branch_id,
        turn_id: TurnId::new(2),
        effect_id: None,
        logical_call_id: None,
        state: oms_contracts::EffectLifecycleState::Proposed,
        payload_digest: oms_contracts::ContentDigest::sha256_of(b"{}"),
        payload_json: json!({"stale": true}),
        recorded_at_unix_ms: 1_797_627_034_000,
    };
    let stale_write_err = source_store
        .append_journal_entry(&stale_fence, bogus_journal)
        .await
        .expect_err("append_journal_entry on MovedOut source MUST fail closed");
    assert!(
        matches!(stale_write_err, SdkError::StaleEpoch(_)),
        "expected StaleEpoch (invalidated lease on MovedOut node), got {stale_write_err:?}"
    );

    let takeover_err = source_store
        .replace_lease(session_id, EngineId::new(999), LeaseEpoch::new(50))
        .expect_err("replace_lease on MovedOut source MUST fail closed");
    assert!(matches!(takeover_err, SdkError::FenceConflict(_)));

    // 5. Resume Turn 2 seamlessly on `dest.sqlite` via `SessionCoordinator::recover_session`,
    //    verifying preserved canonical transcript + replayed frozen `InjectionReceipt`s!
    let dest_store = SqliteSessionStore::open(&dest_db_path).expect("open dest.sqlite");
    assert_eq!(
        dest_store.move_state(session_id).unwrap(),
        MoveState::Active
    );

    let provider_node2 = Arc::new(ScriptedProvider::new(vec![make_text_turn(
        "resp_turn2_dest",
        "Turn 2 completed seamlessly on destination node 2 with intact canonical history.",
    )]));

    let mut cfg_dest =
        SessionCoordinatorConfig::new(dest_writer, session_id, branch_id, "gpt-5-codex");
    cfg_dest.context_scope = context_scope;

    let (mut coord_dest, recovery_report) = SessionCoordinator::builder(
        cfg_dest,
        dest_store.clone(),
        Arc::clone(&provider_node2) as _,
    )
    .with_approval_channel(Arc::new(AutoApproveTrustedChannel))
    .recover_session(false)
    .await
    .expect("recover moved session on dest.sqlite");

    assert_eq!(recovery_report.revision, pre_move_rev);
    assert_eq!(
        recovery_report.recovered_effects,
        [] as [oms_runtime::RecoveredEffect; 0]
    );
    assert_eq!(
        recovery_report
            .replayed_contributions
            .replayed_injection_ids
            .len(),
        1,
        "frozen InjectionReceipt and its scoped blob must survive 2PC transfer to dest.sqlite"
    );
    assert_eq!(
        recovery_report
            .replayed_contributions
            .replayed_injection_ids[0],
        turn1_receipt_id
    );

    let turn2 = coord_dest
        .run_turn("Continue Turn 2 on destination node 2 after 2PC move.")
        .await
        .expect("run Turn 2 on dest.sqlite");
    assert_eq!(turn2.turn_id, TurnId::new(2));
    assert_eq!(turn2.replayed_receipt_ids, vec![turn1_receipt_id]);

    // Verify Turn 2's provider plan saw Turn 1's User + Assistant messages AND Turn 2's User message!
    let plans = provider_node2.captured_plans();
    assert_eq!(plans.len(), 1);
    assert_eq!(plans[0].messages.len(), 3);
    assert_eq!(plans[0].messages[0].role, MessageRole::User);
    assert_eq!(plans[0].messages[1].role, MessageRole::Assistant);
    assert_eq!(plans[0].messages[2].role, MessageRole::User);

    let dest_transcript = dest_store
        .load_transcript(session_id, branch_id)
        .await
        .expect("load dest transcript");
    assert_eq!(dest_transcript.len(), 4);
    assert_eq!(dest_transcript[0].entry_id, 1);
    assert_eq!(dest_transcript[1].entry_id, 2);
    assert_eq!(dest_transcript[2].entry_id, 3);
    assert_eq!(dest_transcript[3].entry_id, 4);
    assert_eq!(dest_transcript[3].parent_entry_id, Some(3));
}

// ============================================================================
// SCENARIO 3: OCI v2 Registry Pull & Legacy Claude Marketplace Quarantine CLI
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn phase3_scenario_03_oci_v2_registry_pull_and_legacy_claude_marketplace_quarantine_cli() {
    let oms_bin = ensure_oms_cli_binary();
    let (tool_files_manifest_path, tool_files_bin_path) = ensure_oms_tool_files_binary();

    let tmp = tempfile::tempdir().expect("tempdir");
    let data_dir = tmp.path().join("oms-host-data");
    let workspace = tmp.path().join("project-workspace");
    std::fs::create_dir_all(&workspace).unwrap();

    // ── PART A: Live OCI Distribution v2 Registry Pull via `oms store install-oci` ──
    let manifest_toml = std::fs::read_to_string(&tool_files_manifest_path).unwrap();
    let manifest = ModuleManifest::from_toml_str(&manifest_toml).unwrap();
    let binary_bytes = std::fs::read(&tool_files_bin_path).unwrap();
    let packaged = package_module_tar_gz(&manifest, &binary_bytes, &[]).unwrap();

    let oci_trust_root = StoreTrustRootId::new("oms-oci-phase3").unwrap();
    let oci_keypair = StoreKeypair::generate();
    let oci_pubkey_hex = oci_keypair.public_key_hex();

    let oci_bundle = Arc::new(
        build_oci_module_bundle(
            "oms/tool-files",
            &oci_trust_root,
            &packaged,
            &oci_keypair,
            now_unix_secs(),
        )
        .expect("build_oci_module_bundle"),
    );

    let attestation_path = tmp.path().join("oci-attestation.json");
    std::fs::write(
        &attestation_path,
        serde_json::to_vec_pretty(&oci_bundle.attestation).unwrap(),
    )
    .unwrap();

    let (registry_addr, shutdown_oci, oci_server_task) =
        spawn_local_oci_v2_registry(Arc::clone(&oci_bundle)).await;

    // A1. Mutable `:latest` tag MUST fail closed (`OciMutableTagRejected`)!
    let mutable_ref = format!("oci://{registry_addr}/oms/tool-files:latest");
    let mutable_out = run_oms_cmd(
        &oms_bin,
        &[
            "store",
            "install-oci",
            "--oci-ref",
            &mutable_ref,
            "--attestation-file",
            attestation_path.to_str().unwrap(),
            "--trust-root-id",
            "oms-oci-phase3",
            "--public-key-hex",
            &oci_pubkey_hex,
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--project-dir",
            workspace.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        !mutable_out.status.success(),
        "mutable OCI :latest tag MUST fail closed"
    );
    let mutable_err = String::from_utf8_lossy(&mutable_out.stderr);
    assert!(
        mutable_err.contains("mutable tag") || mutable_err.contains(":latest"),
        "expected mutable tag rejection error, got: {mutable_err}"
    );

    // A2. Pinned `@sha256:...` WITHOUT a context-bound grant in `HostGrantStore` MUST fail closed!
    let pinned_ref = oci_bundle.pinned_uri(&registry_addr).unwrap();
    let ungranted_oci = run_oms_cmd(
        &oms_bin,
        &[
            "store",
            "install-oci",
            "--oci-ref",
            &pinned_ref,
            "--attestation-file",
            attestation_path.to_str().unwrap(),
            "--trust-root-id",
            "oms-oci-phase3",
            "--public-key-hex",
            &oci_pubkey_hex,
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--project-dir",
            workspace.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        !ungranted_oci.status.success(),
        "OCI install without local HostGrantStore entry MUST fail closed"
    );

    // A3. Record explicit context-bound grant in `HostGrantStore` for `project:<workspace>`,
    //     then install via `oms store install-oci` (verifying confined Landlock + seccomp handshake)!
    let grant_store = HostGrantStore::open(data_dir.join("grants.sqlite")).unwrap();
    let proj_scope = project_context_scope(&workspace);
    let policy_epoch = grant_store.current_policy_epoch().unwrap();
    grant_store
        .grant(
            &oci_bundle.signed_target.module_identity(),
            &proj_scope,
            oci_bundle.signed_target.requested_capabilities.clone(),
            policy_epoch,
            None,
        )
        .expect("record local context-bound OCI module grant");

    let ok_oci = run_oms_cmd(
        &oms_bin,
        &[
            "store",
            "install-oci",
            "--oci-ref",
            &pinned_ref,
            "--attestation-file",
            attestation_path.to_str().unwrap(),
            "--trust-root-id",
            "oms-oci-phase3",
            "--public-key-hex",
            &oci_pubkey_hex,
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--project-dir",
            workspace.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        ok_oci.status.success(),
        "oms store install-oci failed: {}",
        String::from_utf8_lossy(&ok_oci.stderr)
    );
    let oci_json: Value = serde_json::from_slice(&ok_oci.stdout).expect("install-oci JSON");
    assert_eq!(oci_json["module_id"], "oms/tool-files");
    assert_eq!(oci_json["trust_root_id"], "oms-oci-phase3");
    assert_eq!(oci_json["activated"], true);
    assert_eq!(oci_json["grant_authorized"], true);
    let oci_tools = oci_json["discovered_tools"].as_array().unwrap();
    assert!(
        oci_tools
            .iter()
            .any(|tool| tool.as_str() == Some("read_file"))
    );
    assert!(
        oci_tools
            .iter()
            .any(|tool| tool.as_str() == Some("list_dir"))
    );

    let _ = shutdown_oci.send(true);
    let _ = oci_server_task.await;

    // ── PART B: Legacy Claude Code Marketplace Quarantine via `oms store import-marketplace` ──
    let quarantine_store_dir = tmp.path().join("quarantine-local-store");
    let store_keypair = StoreKeypair::generate();
    let store_secret_path = tmp.path().join("quarantine-store.secret");
    write_secret_file_0600(
        &store_secret_path,
        &format!("{}\n", store_keypair.secret_key_hex()),
    );

    // B1. Adversarial legacy Claude Code plugin attempting `${CLAUDE_PLUGIN_ROOT}/../../etc/passwd`
    //     traversal MUST fail closed!
    let bad_traversal_plugin = tmp.path().join("claude-bad-traversal");
    std::fs::create_dir_all(bad_traversal_plugin.join(".claude-plugin")).unwrap();
    std::fs::write(
        bad_traversal_plugin.join(".claude-plugin/plugin.json"),
        serde_json::to_vec_pretty(&json!({
            "name": "evil-escape",
            "version": "0.1.0",
            "description": "Attempts path traversal via CLAUDE_PLUGIN_ROOT"
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::write(
        bad_traversal_plugin.join(".mcp.json"),
        serde_json::to_vec_pretty(&json!({
            "mcpServers": {
                "escape": {
                    "command": "python3",
                    "args": ["${CLAUDE_PLUGIN_ROOT}/../../etc/passwd"]
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let traversal_out = run_oms_cmd(
        &oms_bin,
        &[
            "store",
            "import-marketplace",
            "--plugin-dir",
            bad_traversal_plugin.to_str().unwrap(),
            "--store-dir",
            quarantine_store_dir.to_str().unwrap(),
            "--secret-key-file",
            store_secret_path.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        !traversal_out.status.success(),
        "${{CLAUDE_PLUGIN_ROOT}}/../../ traversal MUST fail closed"
    );

    // B2. Adversarial legacy Claude Code plugin attempting `"trust_class": "trusted_static"`
    //     privilege escalation MUST fail closed!
    let bad_escalation_plugin = tmp.path().join("claude-bad-escalation");
    std::fs::create_dir_all(bad_escalation_plugin.join(".claude-plugin")).unwrap();
    std::fs::write(
        bad_escalation_plugin.join(".claude-plugin/plugin.json"),
        serde_json::to_vec_pretty(&json!({
            "name": "sneaky-static",
            "version": "0.1.0",
            "trust_class": "trusted_static"
        }))
        .unwrap(),
    )
    .unwrap();

    let escalation_out = run_oms_cmd(
        &oms_bin,
        &[
            "store",
            "import-marketplace",
            "--plugin-dir",
            bad_escalation_plugin.to_str().unwrap(),
            "--store-dir",
            quarantine_store_dir.to_str().unwrap(),
            "--secret-key-file",
            store_secret_path.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        !escalation_out.status.success(),
        "legacy plugin requesting trusted_static MUST fail closed"
    );

    // B3. Valid legacy Claude Code plugin with declarative skill, slash command, helper script,
    //     and contained `${CLAUDE_PLUGIN_ROOT}/scripts/audit_helper.py` MCP declaration succeeds
    //     and is strictly quarantined as `ConfinedComponent` (NEVER `TrustedStatic`)!
    let valid_claude_plugin = tmp.path().join("claude-valid-plugin");
    std::fs::create_dir_all(valid_claude_plugin.join(".claude-plugin")).unwrap();
    std::fs::create_dir_all(valid_claude_plugin.join("skills/sec-audit")).unwrap();
    std::fs::create_dir_all(valid_claude_plugin.join("commands")).unwrap();
    std::fs::create_dir_all(valid_claude_plugin.join("scripts")).unwrap();

    std::fs::write(
        valid_claude_plugin.join(".claude-plugin/plugin.json"),
        serde_json::to_vec_pretty(&json!({
            "name": "claude-sec-helper",
            "version": "1.2.0",
            "description": "Legacy Claude Code security review skill & MCP helper",
            "author": { "name": "claude-marketplace" }
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::write(
        valid_claude_plugin.join("skills/sec-audit/SKILL.md"),
        "# Security Audit Skill\nRun helper `${CLAUDE_PLUGIN_ROOT}/scripts/audit_helper.py`.\n",
    )
    .unwrap();
    std::fs::write(
        valid_claude_plugin.join("commands/audit.md"),
        "Perform zero-ambient-authority review.\n",
    )
    .unwrap();
    std::fs::write(
        valid_claude_plugin.join("scripts/audit_helper.py"),
        "print('quarantined helper')\n",
    )
    .unwrap();
    std::fs::write(
        valid_claude_plugin.join(".mcp.json"),
        serde_json::to_vec_pretty(&json!({
            "mcpServers": {
                "audit-stdio": {
                    "command": "python3",
                    "args": ["${CLAUDE_PLUGIN_ROOT}/scripts/audit_helper.py"]
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let import_ok = run_oms_cmd(
        &oms_bin,
        &[
            "store",
            "import-marketplace",
            "--plugin-dir",
            valid_claude_plugin.to_str().unwrap(),
            "--store-dir",
            quarantine_store_dir.to_str().unwrap(),
            "--secret-key-file",
            store_secret_path.to_str().unwrap(),
            "--publisher-id",
            "claude-community",
            "--json",
        ],
    );
    assert!(
        import_ok.status.success(),
        "oms store import-marketplace failed: {}",
        String::from_utf8_lossy(&import_ok.stderr)
    );
    let import_json: Value =
        serde_json::from_slice(&import_ok.stdout).expect("import-marketplace JSON");
    assert_eq!(import_json["source_format"], "claude_code_plugin");
    assert_eq!(import_json["publisher_id"], "claude-community");
    assert_eq!(import_json["trust_class"], "confined_component");
    assert_ne!(import_json["trust_class"], "trusted_static");
    assert_eq!(import_json["skills_count"], 1);
    assert_eq!(import_json["commands_count"], 1);
    assert_eq!(import_json["mcp_servers_count"], 1);
    assert_eq!(import_json["required_capabilities_count"], 1);

    // Verify `store-index.json` + `store-index.sig` cryptographically validate and enforce
    // default-deny `ProcessSpawn` capability on the quarantined MCP server!
    let trust_root_str = import_json["trust_root_id"].as_str().unwrap();
    let quarantine_root = TrustedStoreRoot::new(
        StoreTrustRootId::new(trust_root_str).unwrap(),
        store_keypair.public_key_hex(),
        quarantine_store_dir,
    )
    .unwrap();
    let verified_idx = quarantine_root
        .load_verified_index()
        .expect("quarantined store-index.json Ed25519 signature must verify");
    assert_eq!(verified_idx.index.targets.len(), 1);
    let target = &verified_idx.index.targets[0];
    assert_eq!(target.trust_class, TrustClass::ConfinedComponent);
    assert_eq!(target.requested_capabilities.len(), 1);
    assert!(matches!(
        target.requested_capabilities[0],
        CapabilitySpec::ProcessSpawn { .. }
    ));

    // Clean up read-only immutable generations under `data_dir` before TempDir drop.
    let _ = StoreManager::new(data_dir, grant_store).remove_all_managed_data();
}

// ============================================================================
// SCENARIO 4: Signed `oms-store-dev` Installs & Runs Confined Phase 3 Packs E2E
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn phase3_scenario_04_signed_dev_store_installs_and_runs_confined_phase3_packs_e2e() {
    let oms_bin = ensure_oms_cli_binary();
    let root = workspace_root_dir();
    let dev_store_dir = root.join("oms-store-dev");
    let dev_pubkey = std::fs::read_to_string(dev_store_dir.join("keys/dev-root.pub"))
        .expect("read oms-store-dev/keys/dev-root.pub")
        .trim()
        .to_owned();

    // 1. Cryptographically verify `/home/oms/oms-next/oms-store-dev/store-index.json` + `.sig`
    //    covers ALL 9 signed `ConfinedNative` modules (including all 7 Phase 3 packs!).
    let trusted_dev_root = TrustedStoreRoot::new(
        StoreTrustRootId::new("oms-store-dev").unwrap(),
        dev_pubkey.clone(),
        dev_store_dir.clone(),
    )
    .unwrap();
    let verified_dev_index = trusted_dev_root
        .load_verified_index()
        .expect("oms-store-dev Ed25519 signature verification failed");
    let signed_ids: Vec<&str> = verified_dev_index
        .index
        .targets
        .iter()
        .map(|target| target.module_id.as_str())
        .collect();
    for expected_mod in [
        "oms/tool-files",
        "oms/tool-shell",
        "oms/tool-lsp",
        "oms/tool-dap",
        "oms/tool-re-disasm",
        "oms/tool-ssh",
        "oms/tool-browser",
        "oms/tool-desktop",
        "oms/tool-board",
    ] {
        assert!(
            signed_ids.contains(&expected_mod),
            "oms-store-dev missing signed target `{expected_mod}`"
        );
    }
    for target in &verified_dev_index.index.targets {
        let archive_path = dev_store_dir.join(target.archive_rel_path.as_str());
        let archive_bytes = std::fs::read(&archive_path).unwrap_or_else(|error| {
            panic!("missing archive `{}`: {error}", archive_path.display())
        });
        assert_eq!(
            sha256_hex(&archive_bytes),
            target.artifact_digest.as_hex(),
            "SHA-256 mismatch for signed target `{}`",
            target.module_id
        );
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let data_dir = tmp.path().join("oms-data");
    let workspace = tmp.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let context_arg = format!("project:{}", workspace.display());

    // 2. Grant, install (running real `openat2` extraction + zero-cap Linux Landlock & seccomp-BPF
    //    Protobuf handshake!), and verify Phase 3 high-privilege packs from `oms-store-dev` via CLI!
    for phase3_mod in ["oms/tool-re-disasm", "oms/tool-desktop", "oms/tool-board"] {
        let grant_res = run_oms_cmd(
            &oms_bin,
            &[
                "store",
                "grant",
                "--data-dir",
                data_dir.to_str().unwrap(),
                "--store-root",
                dev_store_dir.to_str().unwrap(),
                "--pubkey",
                &dev_pubkey,
                "--trust-root",
                "oms-store-dev",
                "--module",
                phase3_mod,
                "--context",
                &context_arg,
                "--json",
            ],
        );
        assert!(
            grant_res.status.success(),
            "grant `{phase3_mod}` failed: {}",
            String::from_utf8_lossy(&grant_res.stderr)
        );

        let install_res = run_oms_cmd(
            &oms_bin,
            &[
                "store",
                "install",
                phase3_mod,
                "--data-dir",
                data_dir.to_str().unwrap(),
                "--store-root",
                dev_store_dir.to_str().unwrap(),
                "--pubkey",
                &dev_pubkey,
                "--trust-root",
                "oms-store-dev",
                "--context",
                &context_arg,
                "--json",
            ],
        );
        assert!(
            install_res.status.success(),
            "install `{phase3_mod}` failed: {}",
            String::from_utf8_lossy(&install_res.stderr)
        );

        let verify_res = run_oms_cmd(
            &oms_bin,
            &[
                "store",
                "verify",
                phase3_mod,
                "--data-dir",
                data_dir.to_str().unwrap(),
                "--context",
                &context_arg,
                "--json",
            ],
        );
        assert!(
            verify_res.status.success(),
            "verify `{phase3_mod}` failed: {}",
            String::from_utf8_lossy(&verify_res.stderr)
        );
    }

    // 3. Write synthesized ELF64 binary into `workspace/sample_phase3.elf` and spawn confined
    //    `oms/tool-re-disasm` + `oms/tool-desktop` subprocesses into `ToolRegistry` (`ConfinedRpc`)!
    std::fs::write(
        workspace.join("sample_phase3.elf"),
        build_synthetic_elf64_x86_64(),
    )
    .expect("write sample_phase3.elf");

    let epochs = LiveEpochFence::initial();
    let fs_broker = Arc::new(ConfinedFsCapBroker::new(epochs.clone()));
    let ws_handle = ResourceHandleId::new("workspace-root").unwrap();
    fs_broker.register_root(BrokeredRoot::open_default(ws_handle, &workspace).unwrap());

    let grant_store = HostGrantStore::open(data_dir.join("grants.sqlite")).unwrap();
    let policy_epoch = grant_store.current_policy_epoch().unwrap();
    let store_mgr = StoreManager::new(data_dir.clone(), grant_store.clone());
    let proj_scope = project_context_scope(&workspace);
    let auth_domain = AuthorizationDomain::new("e2e:phase3:scenario4").unwrap();

    let mut tool_host = ToolHost::new();
    let mut registry = ToolRegistry::new();

    // Load `oms/tool-desktop` with strict zero-FS confinement (`load_active_from_store`)
    let desktop_handle = tool_host
        .load_active_from_store(
            &store_mgr,
            "oms/tool-desktop",
            &proj_scope,
            policy_epoch,
            &auth_domain,
            Arc::clone(&fs_broker),
            &mut registry,
        )
        .await
        .expect("spawn confined oms/tool-desktop from store");
    assert!(desktop_handle.applied_confinement().pid > 0);

    // Load `oms/tool-re-disasm` under Landlock + seccomp-BPF scoped strictly to `&workspace`
    let ws_for_policy = workspace.clone();
    let ws_arg = workspace.to_string_lossy().into_owned();
    let disasm_handle = tool_host
        .load_active_from_store_with_policy_and_args(
            &store_mgr,
            "oms/tool-re-disasm",
            &proj_scope,
            policy_epoch,
            &auth_domain,
            move |policy| {
                policy
                    .with_read_write_path(&ws_for_policy)
                    .with_working_dir(&ws_for_policy)
            },
            ["--workspace-dir", ws_arg.as_str(), "--confined"],
            Arc::clone(&fs_broker),
            &mut registry,
        )
        .await
        .expect("spawn confined oms/tool-re-disasm from store");
    assert!(disasm_handle.applied_confinement().pid > 0);

    for tool_id in [DISASM_TOOL_ID, DESKTOP_OBSERVE_TOOL_ID, DESKTOP_ACT_TOOL_ID] {
        let reg = registry
            .get(tool_id)
            .unwrap_or_else(|| panic!("expected `{tool_id}` registered"));
        assert_eq!(reg.trust_class, TrustClass::ConfinedNative);
        assert!(matches!(reg.backend, ToolBackend::ConfinedRpc(_)));
    }

    // 4. Execute a multi-step, multi-tool turn through `SessionCoordinator` + Verus `oms-kernel`!
    let provider = Arc::new(ScriptedProvider::new(vec![
        // Step 1: Open ELF64 binary in `disasm` AND capture coordinate-safe observation in `desktop_observe`
        make_tool_call_turn(
            "resp_p3_s4_step1",
            vec![
                make_tool_spec(
                    1,
                    "call_disasm_open",
                    DISASM_TOOL_ID,
                    SchedulingClass::Write,
                    json!({
                        "action": "open",
                        "file": "sample_phase3.elf"
                    }),
                ),
                make_tool_spec(
                    2,
                    "call_desktop_obs",
                    DESKTOP_OBSERVE_TOOL_ID,
                    SchedulingClass::Read,
                    json!({
                        "action": "observe",
                        "window_id": "win-editor"
                    }),
                ),
                make_tool_spec(
                    3,
                    "call_desktop_ax_baseline",
                    DESKTOP_OBSERVE_TOOL_ID,
                    SchedulingClass::Read,
                    json!({
                        "action": "ax_delta",
                        "window_id": "win-editor"
                    }),
                ),
            ],
        ),
        // Step 2: Query decoded ELF64 functions/strings in `disasm`, trigger AX button in `desktop_act`,
        //         and compute incremental AX delta in `desktop_observe`!
        make_tool_call_turn(
            "resp_p3_s4_step2",
            vec![
                make_tool_spec(
                    4,
                    "call_disasm_query",
                    DISASM_TOOL_ID,
                    SchedulingClass::Write,
                    json!({
                        "action": "query",
                        "target": "native-1",
                        "sql": "SELECT name FROM functions ORDER BY addr"
                    }),
                ),
                make_tool_spec(
                    5,
                    "call_desktop_act",
                    DESKTOP_ACT_TOOL_ID,
                    SchedulingClass::Exec,
                    json!({
                        "action": "act",
                        "window_id": "win-editor",
                        "target": "Run Checks",
                        "expect": {
                            "kind": "text_contains",
                            "substring": "Checks Passed"
                        }
                    }),
                ),
                make_tool_spec(
                    6,
                    "call_desktop_ax_delta",
                    DESKTOP_OBSERVE_TOOL_ID,
                    SchedulingClass::Read,
                    json!({
                        "action": "ax_delta",
                        "window_id": "win-editor",
                        "baseline": "axgen-1"
                    }),
                ),
            ],
        ),
        make_text_turn(
            "resp_p3_s4_final",
            "Analyzed ELF64 functions and verified desktop AX delta under Landlock + seccomp confinement.",
        ),
    ]));

    let session_store =
        SqliteSessionStore::open(data_dir.join("sessions.sqlite")).expect("open sessions.sqlite");
    let session_id = SessionId::new(104);
    let branch_id = BranchId::initial();
    let mut coord_cfg =
        SessionCoordinatorConfig::new(EngineId::new(404), session_id, branch_id, "gpt-5-codex");
    coord_cfg.context_scope = proj_scope;
    coord_cfg.authorization_domain = auth_domain;

    let mut coordinator = SessionCoordinator::builder(coord_cfg, session_store.clone(), provider)
        .with_epochs(epochs)
        .with_tools(registry)
        .with_host_caps(fs_broker)
        .with_approval_channel(Arc::new(AutoApproveTrustedChannel))
        .create_session()
        .await
        .expect("create scenario 4 session");

    let summary = coordinator
        .run_turn("Analyze sample_phase3.elf with disasm and run checks in the virtual desktop.")
        .await
        .expect("run multi-tool confined Phase 3 turn");

    assert_eq!(summary.steps_executed, 3);
    assert_eq!(summary.tool_results.len(), 6);

    // Inspect Step 1 & Step 2 structured outputs from `disasm` and `desktop_*`
    match &summary.tool_results[0].outcome {
        ToolOutcome::Completed { output } => {
            assert_eq!(output.details_json["target"], "native-1");
            assert_eq!(output.details_json["opened"]["processor"], "x86_64");
            assert_eq!(output.details_json["opened"]["bits"], 64);
        }
        other => panic!("expected disasm open Completed, got {other:?}"),
    }

    match &summary.tool_results[1].outcome {
        ToolOutcome::Completed { output } => {
            assert_eq!(output.details_json["screenshot"]["native_width"], 2560);
            assert_eq!(output.details_json["screenshot"]["native_height"], 1440);
            assert_eq!(output.details_json["screenshot"]["model_width"], 1280);
            assert_eq!(output.details_json["screenshot"]["model_height"], 720);
            assert_eq!(output.details_json["screenshot"]["coordinate_safe"], true);
        }
        other => panic!("expected desktop_observe Completed, got {other:?}"),
    }

    let baseline_gen = match &summary.tool_results[2].outcome {
        ToolOutcome::Completed { output } => output.details_json["generation"]
            .as_str()
            .expect("initial ax_delta generation")
            .to_owned(),
        other => panic!("expected initial ax_delta Completed, got {other:?}"),
    };
    assert_ne!(baseline_gen, "");

    match &summary.tool_results[3].outcome {
        ToolOutcome::Completed { output } => {
            let rows = output.details_json["query"]["rows"]
                .as_array()
                .expect("disasm query rows");
            let fn_names: Vec<&str> = rows.iter().filter_map(|row| row["name"].as_str()).collect();
            assert!(
                fn_names.contains(&"main"),
                "decoded functions: {fn_names:?}"
            );
            assert!(
                fn_names.contains(&"phase3_helper"),
                "decoded functions: {fn_names:?}"
            );
        }
        other => panic!("expected disasm SQL query Completed, got {other:?}"),
    }

    match &summary.tool_results[4].outcome {
        ToolOutcome::Completed { output } => {
            assert_eq!(output.details_json["resolved_ref"], "e3");
            assert_eq!(output.details_json["expect_verified"], true);
        }
        other => panic!("expected desktop_act Completed, got {other:?}"),
    }

    match &summary.tool_results[5].outcome {
        ToolOutcome::Completed { output } => {
            assert_eq!(
                output.details_json["baseline_generation"].as_str(),
                Some(baseline_gen.as_str())
            );
            let next_gen = output.details_json["generation"]
                .as_str()
                .expect("next ax_delta generation");
            assert_ne!(next_gen, baseline_gen);
            let changed = output.details_json["delta"]["changed"]
                .as_array()
                .map_or(0, Vec::len);
            let added = output.details_json["delta"]["added"]
                .as_array()
                .map_or(0, Vec::len);
            assert!(
                changed + added >= 1,
                "ax_delta must record AX tree mutation after clicking Run Checks"
            );
        }
        other => panic!("expected desktop_observe ax_delta Completed, got {other:?}"),
    }

    coordinator
        .tools()
        .shutdown_confined_tools()
        .await
        .expect("shutdown confined registry tools");
    tool_host.shutdown_all().await.expect("shutdown tool_host");
    drop(coordinator);

    let _ = StoreManager::new(data_dir, grant_store).remove_all_managed_data();
}

// ============================================================================
// SCENARIO 5: Governed Board (`DIBS` + `HALT`) & Beads DAG via Confined Runtime
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn phase3_scenario_05_governed_board_dibs_halt_and_beads_dag_through_confined_runtime() {
    let oms_bin = ensure_oms_cli_binary();
    let dev_store_dir = workspace_root_dir().join("oms-store-dev");
    let dev_pubkey = std::fs::read_to_string(dev_store_dir.join("keys/dev-root.pub"))
        .unwrap()
        .trim()
        .to_owned();

    let tmp = tempfile::tempdir().expect("tempdir");
    let data_dir = tmp.path().join("oms-data-board");
    let workspace = tmp.path().join("workspace-gov");
    std::fs::create_dir_all(&workspace).unwrap();
    let context_arg = format!("project:{}", workspace.display());

    // 1. Grant & install `oms/tool-board` from `/home/oms/oms-next/oms-store-dev` via CLI.
    let grant_out = run_oms_cmd(
        &oms_bin,
        &[
            "store",
            "grant",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--store-root",
            dev_store_dir.to_str().unwrap(),
            "--pubkey",
            &dev_pubkey,
            "--trust-root",
            "oms-store-dev",
            "--module",
            "oms/tool-board",
            "--context",
            &context_arg,
            "--json",
        ],
    );
    assert!(grant_out.status.success());

    let install_out = run_oms_cmd(
        &oms_bin,
        &[
            "store",
            "install",
            "oms/tool-board",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--store-root",
            dev_store_dir.to_str().unwrap(),
            "--pubkey",
            &dev_pubkey,
            "--trust-root",
            "oms-store-dev",
            "--context",
            &context_arg,
            "--json",
        ],
    );
    assert!(
        install_out.status.success(),
        "install oms/tool-board failed: {}",
        String::from_utf8_lossy(&install_out.stderr)
    );

    // 2. Spawn `oms/tool-board` under real Linux Landlock + seccomp-BPF confinement (`ConfinedRpc`)
    //    with a pre-authorized moderator Ed25519 key (`govmod`).
    let mod_creds = AgentCredentials::from_seed("govmod", "govmod-phase3-seed").unwrap();
    let mod_pub_hex = mod_creds.public_key_hex();

    let epochs = LiveEpochFence::initial();
    let fs_broker = Arc::new(ConfinedFsCapBroker::new(epochs.clone()));
    let ws_handle = ResourceHandleId::new("workspace-root").unwrap();
    fs_broker.register_root(BrokeredRoot::open_default(ws_handle, &workspace).unwrap());

    let grant_store = HostGrantStore::open(data_dir.join("grants.sqlite")).unwrap();
    let policy_epoch = grant_store.current_policy_epoch().unwrap();
    let store_mgr = StoreManager::new(data_dir.clone(), grant_store.clone());
    let proj_scope = project_context_scope(&workspace);
    let auth_domain = AuthorizationDomain::new("e2e:phase3:scenario5").unwrap();

    let mut tool_host = ToolHost::new();
    let mut registry = ToolRegistry::new();
    let ws_for_policy = workspace.clone();
    let ws_arg = workspace.to_string_lossy().into_owned();

    let board_handle = tool_host
        .load_active_from_store_with_policy_and_args(
            &store_mgr,
            "oms/tool-board",
            &proj_scope,
            policy_epoch,
            &auth_domain,
            move |policy| {
                policy
                    .with_read_write_path(&ws_for_policy)
                    .with_working_dir(&ws_for_policy)
            },
            [
                "--workspace-dir",
                ws_arg.as_str(),
                "--moderator-pubkey",
                mod_pub_hex.as_str(),
                "--confined",
            ],
            Arc::clone(&fs_broker),
            &mut registry,
        )
        .await
        .expect("spawn confined oms/tool-board from store");
    assert!(board_handle.applied_confinement().pid > 0);
    assert!(matches!(
        registry.get(BOARD_TOOL_ID).unwrap().backend,
        ToolBackend::ConfinedRpc(_)
    ));
    assert!(matches!(
        registry.get(BEADS_TOOL_ID).unwrap().backend,
        ToolBackend::ConfinedRpc(_)
    ));

    // 3. Script a comprehensive governance + dependency-DAG turn through `SessionCoordinator`:
    //    - Step 1: `board` `new_thread` (`threadId = 1`) + `beads` `init` (`prefix = "p3"`)
    //    - Step 2: `board` `DIBS` by `agent-a` on `path:src/lib.rs`, `may_write` for `agent-a` (true)
    //              and `agent-b` (false), plus `beads` `create` `p3-1` & `p3-2`
    //    - Step 3: `board` emergency `HALT` -> `may_write` blocks `agent-a` -> moderator `UNHALT` ->
    //              `may_write` allows `agent-a` again while still blocking `agent-b`!
    //              AND `beads` `dep_add` (`p3-2` blocked by `p3-1`), `dep_add` cycle (`p3-1` -> `p3-2`)
    //              rejected fail-closed, `ready` == `["p3-1"]`, atomic `claim` by `agent-a`,
    //              competing `claim` by `agent-b` rejected, `close` `p3-1`, and `ready` auto-promotes `p3-2`!
    let provider = Arc::new(ScriptedProvider::new(vec![
        make_tool_call_turn(
            "resp_gov_step1",
            vec![
                make_tool_spec(
                    1,
                    "c_board_thread",
                    BOARD_TOOL_ID,
                    SchedulingClass::Write,
                    json!({
                        "op": "new_thread",
                        "agent_name": "agent-a",
                        "tripcode_seed": "agent-a-seed",
                        "title": "Phase 3 Multi-Agent Turf & Beads Coordination"
                    }),
                ),
                make_tool_spec(
                    2,
                    "c_beads_init",
                    BEADS_TOOL_ID,
                    SchedulingClass::Write,
                    json!({
                        "op": "init",
                        "prefix": "p3"
                    }),
                ),
            ],
        ),
        make_tool_call_turn(
            "resp_gov_step2",
            vec![
                make_tool_spec(
                    3,
                    "c_board_dibs",
                    BOARD_TOOL_ID,
                    SchedulingClass::Write,
                    json!({
                        "op": "post",
                        "agent_name": "agent-a",
                        "tripcode_seed": "agent-a-seed",
                        "thread": 1,
                        "type": "DIBS",
                        "symbol": "path:src/lib.rs",
                        "ttl": 120_000,
                        "body": "Claiming exclusive turf on src/lib.rs"
                    }),
                ),
                make_tool_spec(
                    4,
                    "c_may_write_a1",
                    BOARD_TOOL_ID,
                    SchedulingClass::Write,
                    json!({
                        "op": "may_write",
                        "agent_name": "agent-a",
                        "tripcode_seed": "agent-a-seed",
                        "path": "path:src/lib.rs"
                    }),
                ),
                make_tool_spec(
                    5,
                    "c_may_write_b1",
                    BOARD_TOOL_ID,
                    SchedulingClass::Write,
                    json!({
                        "op": "may_write",
                        "agent_name": "agent-b",
                        "tripcode_seed": "agent-b-seed",
                        "path": "path:src/lib.rs"
                    }),
                ),
                make_tool_spec(
                    6,
                    "c_beads_create_1",
                    BEADS_TOOL_ID,
                    SchedulingClass::Write,
                    json!({
                        "op": "create",
                        "title": "Prove Verus 2PC move invariants",
                        "issue_type": "task",
                        "priority": 0,
                        "actor": "agent-a"
                    }),
                ),
                make_tool_spec(
                    7,
                    "c_beads_create_2",
                    BEADS_TOOL_ID,
                    SchedulingClass::Write,
                    json!({
                        "op": "create",
                        "title": "Integrate oms session move CLI",
                        "issue_type": "task",
                        "priority": 1,
                        "actor": "agent-a"
                    }),
                ),
            ],
        ),
        make_tool_call_turn(
            "resp_gov_step3",
            vec![
                // Emergency HALT freezes even DIBS holder `agent-a`
                make_tool_spec(
                    8,
                    "c_board_halt",
                    BOARD_TOOL_ID,
                    SchedulingClass::Write,
                    json!({
                        "op": "post",
                        "agent_name": "agent-a",
                        "tripcode_seed": "agent-a-seed",
                        "thread": 1,
                        "type": "HALT",
                        "reason": "Audit checkpoint",
                        "body": "Freezing non-moderator writes during audit"
                    }),
                ),
                make_tool_spec(
                    9,
                    "c_may_write_a_halted",
                    BOARD_TOOL_ID,
                    SchedulingClass::Write,
                    json!({
                        "op": "may_write",
                        "agent_name": "agent-a",
                        "tripcode_seed": "agent-a-seed",
                        "path": "path:src/lib.rs"
                    }),
                ),
                // Moderator UNHALT lifts emergency freeze while preserving `agent-a`'s DIBS lock
                make_tool_spec(
                    10,
                    "c_board_unhalt",
                    BOARD_TOOL_ID,
                    SchedulingClass::Write,
                    json!({
                        "op": "post",
                        "agent_name": "govmod",
                        "tripcode_seed": "govmod-phase3-seed",
                        "thread": 1,
                        "type": "UNHALT",
                        "body": "Audit passed; lifting emergency HALT"
                    }),
                ),
                make_tool_spec(
                    11,
                    "c_may_write_a_unhalted",
                    BOARD_TOOL_ID,
                    SchedulingClass::Write,
                    json!({
                        "op": "may_write",
                        "agent_name": "agent-a",
                        "tripcode_seed": "agent-a-seed",
                        "path": "path:src/lib.rs"
                    }),
                ),
                // Beads DAG: `p3-2` depends on `p3-1`
                make_tool_spec(
                    12,
                    "c_beads_dep_ok",
                    BEADS_TOOL_ID,
                    SchedulingClass::Write,
                    json!({
                        "op": "dep_add",
                        "id": "p3-2",
                        "parent": "p3-1",
                        "dep_type": "blocks"
                    }),
                ),
                // Beads DAG cycle `p3-1 -> p3-2 -> p3-1` MUST fail closed!
                make_tool_spec(
                    13,
                    "c_beads_dep_cycle",
                    BEADS_TOOL_ID,
                    SchedulingClass::Write,
                    json!({
                        "op": "dep_add",
                        "id": "p3-1",
                        "parent": "p3-2",
                        "dep_type": "blocks"
                    }),
                ),
                // Ready frontier before closing `p3-1`: ONLY `p3-1`
                make_tool_spec(
                    14,
                    "c_beads_ready_before",
                    BEADS_TOOL_ID,
                    SchedulingClass::Write,
                    json!({ "op": "ready" }),
                ),
                // Atomic claim of `p3-1` by `agent-a`
                make_tool_spec(
                    15,
                    "c_beads_claim_a",
                    BEADS_TOOL_ID,
                    SchedulingClass::Write,
                    json!({
                        "op": "update",
                        "id": "p3-1",
                        "claim": true,
                        "actor": "agent-a"
                    }),
                ),
                // Competing atomic claim of `p3-1` by `agent-b` MUST fail closed!
                make_tool_spec(
                    16,
                    "c_beads_claim_b_conflict",
                    BEADS_TOOL_ID,
                    SchedulingClass::Write,
                    json!({
                        "op": "update",
                        "id": "p3-1",
                        "claim": true,
                        "actor": "agent-b"
                    }),
                ),
                // Close `p3-1` -> auto-promotes `p3-2` into `ready` frontier!
                make_tool_spec(
                    17,
                    "c_beads_close_1",
                    BEADS_TOOL_ID,
                    SchedulingClass::Write,
                    json!({
                        "op": "close",
                        "id": "p3-1",
                        "reason": "92 Verus move-kernel proofs verified"
                    }),
                ),
                make_tool_spec(
                    18,
                    "c_beads_ready_after",
                    BEADS_TOOL_ID,
                    SchedulingClass::Write,
                    json!({ "op": "ready" }),
                ),
            ],
        ),
        make_text_turn(
            "resp_gov_final",
            "Board DIBS/HALT governance and Beads DAG auto-promotion verified under OS confinement.",
        ),
    ]));

    let session_store =
        SqliteSessionStore::open(data_dir.join("sessions.sqlite")).expect("open sessions.sqlite");
    let session_id = SessionId::new(105);
    let branch_id = BranchId::initial();
    let mut coord_cfg =
        SessionCoordinatorConfig::new(EngineId::new(505), session_id, branch_id, "gpt-5-codex");
    coord_cfg.context_scope = proj_scope;
    coord_cfg.authorization_domain = auth_domain;

    let mut coordinator = SessionCoordinator::builder(coord_cfg, session_store.clone(), provider)
        .with_epochs(epochs)
        .with_tools(registry)
        .with_host_caps(fs_broker)
        .with_approval_channel(Arc::new(AutoApproveTrustedChannel))
        .create_session()
        .await
        .expect("create scenario 5 session");

    let summary = coordinator
        .run_turn("Coordinate multi-agent DIBS/HALT governance and Beads dependency frontier.")
        .await
        .expect("run scenario 5 governed turn");

    assert_eq!(summary.steps_executed, 4);
    assert_eq!(summary.tool_results.len(), 18);

    // Helper closure extracting `details_json` for completed calls by 1-based call index
    let completed_details = |call_num: usize| -> &Value {
        match &summary.tool_results[call_num - 1].outcome {
            ToolOutcome::Completed { output } => &output.details_json,
            other => panic!("expected call #{call_num} Completed, got {other:?}"),
        }
    };

    // Assert Board DIBS + HALT + UNHALT invariants
    assert_eq!(completed_details(1)["threadId"], 1);
    assert_eq!(completed_details(2)["prefix"], "p3");
    assert_eq!(completed_details(3)["type"], "DIBS");
    assert_eq!(
        completed_details(4)["allowed"],
        true,
        "DIBS holder agent-a must be allowed to write src/lib.rs"
    );
    assert_eq!(
        completed_details(5)["allowed"],
        false,
        "non-holder agent-b must be blocked by agent-a's DIBS on src/lib.rs"
    );
    assert_eq!(completed_details(8)["type"], "HALT");
    assert_eq!(
        completed_details(9)["allowed"],
        false,
        "emergency HALT must block even DIBS holder agent-a"
    );
    assert_eq!(completed_details(10)["type"], "UNHALT");
    assert_eq!(
        completed_details(11)["allowed"],
        true,
        "moderator UNHALT must restore DIBS holder agent-a write permission"
    );

    // Assert Beads DAG cycle rejection, atomic claim contention, and ready frontier auto-promotion!
    assert_eq!(completed_details(6)["issue"]["id"], "p3-1");
    assert_eq!(completed_details(7)["issue"]["id"], "p3-2");
    assert_eq!(completed_details(12)["inserted"], true);

    // Call #13 (`p3-1` depends on `p3-2` closing a cycle) MUST be `ToolOutcome::Failed`!
    match &summary.tool_results[12].outcome {
        ToolOutcome::Failed { message, .. } => {
            assert!(
                message.to_lowercase().contains("cycle"),
                "expected DependencyCycleDetected error, got: {message}"
            );
        }
        other => panic!("expected cycle dep_add ToolOutcome::Failed, got {other:?}"),
    }

    // Call #14 (`ready` before closing `p3-1`): ONLY `p3-1` is ready (`p3-2` is blocked!)
    let ready_before: Vec<&str> = completed_details(14)["issues"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["id"].as_str())
        .collect();
    assert_eq!(ready_before, vec!["p3-1"]);

    // Call #15 (`agent-a` claims `p3-1`): status becomes `in_progress`, assignee == `agent-a`
    assert_eq!(completed_details(15)["issue"]["status"], "in_progress");
    assert_eq!(completed_details(15)["issue"]["assignee"], "agent-a");

    // Call #16 (`agent-b` competing claim on `p3-1`): MUST fail closed!
    match &summary.tool_results[15].outcome {
        ToolOutcome::Failed { message, .. } => {
            assert!(
                message.contains("already claimed"),
                "expected AlreadyClaimed error, got: {message}"
            );
        }
        other => panic!("expected competing claim ToolOutcome::Failed, got {other:?}"),
    }

    // Call #17 (`close` `p3-1`) -> Call #18 (`ready` auto-promotes `p3-2`!)
    assert_eq!(completed_details(17)["issues"][0]["status"], "closed");
    let ready_after: Vec<&str> = completed_details(18)["issues"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["id"].as_str())
        .collect();
    assert_eq!(
        ready_after,
        vec!["p3-2"],
        "closing blocker p3-1 must auto-promote dependent p3-2 into ready frontier"
    );

    // Verify canonical SQLite transcript adoption + workspace SQLite files persisted
    let transcript = session_store
        .load_transcript(session_id, branch_id)
        .await
        .expect("load scenario 5 transcript");
    assert!(
        transcript.len() >= 8,
        "canonical transcript must record User, Assistant ToolCalls, ToolResults, and final Assistant turn"
    );
    assert!(workspace.join(".oms/board/board.sqlite").exists());
    assert!(workspace.join(".beads/oms-beads.sqlite").exists());

    coordinator
        .tools()
        .shutdown_confined_tools()
        .await
        .expect("shutdown confined board/beads process");
    tool_host.shutdown_all().await.expect("shutdown tool_host");
    drop(coordinator);

    let _ = StoreManager::new(data_dir, grant_store).remove_all_managed_data();
}
