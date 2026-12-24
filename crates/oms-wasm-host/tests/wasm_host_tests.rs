//! End-to-end integration tests for `oms-wasm-host` (`ConfinedComponent` — RFC-0001 §§4.1, 4.3, 7 Phase 2).
//!
//! Compiles the real Rust `wasm32-wasip2` Component Model guest in `tests/guest-tool/`
//! and loads its actual `.wasm` component binary into [`WasmComponentHost`], proving:
//! 1. Authorized brokered FS reads succeed via `ConfinedFsCapBroker` AND `oms_sdk::Tool`.
//! 2. Unknown roots, path traversal, symlink escapes, revoked roots, and stale fencing epochs are denied.
//! 3. Zero ambient WASI filesystem or environment authority (`std::fs::read_to_string("/etc/hostname")` fails).
//! 4. Fuel exhaustion deterministically traps infinite CPU loops (`WasmHostError::FuelExhausted`).
//! 5. Linear memory cap via `StoreLimitsBuilder` deterministically traps memory bombs (`WasmHostError::MemoryLimitExceeded`).
//! 6. Per-invocation host-call quota deterministically traps spamming guests (`WasmHostError::HostCallQuotaExceeded`).
//! 7. Output byte cap rejects oversized guest responses (`WasmHostError::OutputLimitExceeded`).
//! 8. Epoch interruption deterministically aborts stalled guests (`WasmHostError::ExecutionTimedOut`).

#![allow(
    clippy::expect_used,
    clippy::let_underscore_must_use,
    clippy::panic,
    clippy::unwrap_used,
    reason = "test code"
)]

use std::{
    path::PathBuf,
    process::Command,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};

use async_trait::async_trait;
use oms_contracts::{
    ArtifactDigest, AuthorizationBinding, BranchId, CapabilityEpoch, CapabilitySpec, ContentBlock,
    ContentDigest, FsConstraints, LeaseEpoch, LogicalCallId, PolicyEpoch, RelativeResourcePath,
    ResourceHandleId, SessionId, ToolInvocation, TurnId,
};
use oms_sdk::{
    CancelSignal, HostCapProxy, HostFsListRequest, HostFsListResponse, HostFsReadRequest,
    HostFsReadResponse, ProgressReporter, SdkError, Tool, ToolExecutionContext,
};
use oms_security_runtime::{BrokeredRoot, ConfinedFsCapBroker, LiveEpochFence};
use oms_wasm_host::{
    WasmComponentConfig, WasmComponentHost, WasmComponentTool, WasmHostError,
    WasmInvocationContext, WasmToolDescriptor,
};

static BASE_HOST: OnceLock<WasmComponentHost> = OnceLock::new();

/// Compile `tests/guest-tool` for `wasm32-wasip2` (release, stripped) once per test binary
/// run and compile it into a shared base [`WasmComponentHost`].
fn shared_host_with_config(config: WasmComponentConfig) -> WasmComponentHost {
    let base = BASE_HOST.get_or_init(|| {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let guest_manifest = manifest_dir.join("tests/guest-tool/Cargo.toml");
        let guest_target_dir = manifest_dir.join("target/guest-tool-build");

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
            // Keep guest build independent of caller-specific RUSTFLAGS on x86_64 host.
            .env_remove("RUSTFLAGS")
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .output()
            .expect("failed to execute cargo build for wasm32-wasip2 guest component");

        assert!(
            output.status.success(),
            "failed to compile wasm32-wasip2 guest component:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );

        let wasm_path = guest_target_dir.join("wasm32-wasip2/release/oms_wasm_guest_tool.wasm");
        WasmComponentHost::from_file(&wasm_path, WasmComponentConfig::default()).unwrap_or_else(
            |err| {
                panic!(
                    "failed to compile wasm component from '{}': {err}",
                    wasm_path.display()
                )
            },
        )
    });

    base.with_config(config)
        .expect("with_config must succeed for valid test config")
}

fn setup_confined_broker() -> (
    tempfile::TempDir,
    LiveEpochFence,
    Arc<ConfinedFsCapBroker>,
    ResourceHandleId,
) {
    let dir = tempfile::tempdir().expect("create temp workspace");
    let workspace = dir.path().join("workspace");
    std::fs::create_dir_all(workspace.join("nested")).expect("create workspace dirs");
    std::fs::write(
        workspace.join("hello.txt"),
        b"Hello from ConfinedComponent!\n",
    )
    .expect("write hello.txt");
    std::fs::write(workspace.join("nested/data.txt"), b"0123456789abcdef")
        .expect("write nested/data.txt");

    // Sibling file strictly outside the authorized root handle.
    std::fs::write(dir.path().join("secret.txt"), b"TOP-SECRET-OUTSIDE-ROOT")
        .expect("write secret.txt");

    #[cfg(unix)]
    {
        let _ = std::os::unix::fs::symlink(
            dir.path().join("secret.txt"),
            workspace.join("escape_link.txt"),
        );
    }

    let epochs = LiveEpochFence::initial();
    let broker = Arc::new(ConfinedFsCapBroker::new(epochs.clone()));
    let root_handle = ResourceHandleId::new("workspace-root").expect("valid handle");
    let brokered = BrokeredRoot::open_default(root_handle.clone(), &workspace)
        .expect("open confined broker root");
    broker.register_root(brokered);

    (dir, epochs, broker, root_handle)
}

fn workspace_fs_read_grant() -> Vec<CapabilitySpec> {
    vec![CapabilitySpec::FsRead {
        root_handle: ResourceHandleId::new("workspace-root").unwrap(),
        subpath: None,
        constraints: FsConstraints {
            allow_subdirectories: true,
            ..FsConstraints::default()
        },
    }]
}

fn make_tool_invocation(
    tool_id: &str,
    arguments_json: serde_json::Value,
    lease_epoch: LeaseEpoch,
    policy_epoch: PolicyEpoch,
    capability_epoch: CapabilityEpoch,
) -> ToolInvocation {
    ToolInvocation {
        logical_call_id: LogicalCallId::new(1),
        tool_id: tool_id.to_owned(),
        arguments_json,
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: Some(AuthorizationBinding {
            module_digest: ArtifactDigest::sha256_of(b"oms-wasm-guest-tool"),
            tool_id: tool_id.to_owned(),
            finalized_op_digest: ContentDigest::sha256_of(b"op"),
            resolved_resource_ids: vec![ResourceHandleId::new("workspace-root").unwrap()],
            logical_call_id: LogicalCallId::new(1),
            session_id: SessionId::initial(),
            branch_id: BranchId::initial(),
            lease_epoch,
            policy_epoch,
            capability_epoch,
        }),
        granted_capabilities: workspace_fs_read_grant(),
    }
}

struct CountingHostCapProxy {
    inner: Arc<dyn HostCapProxy>,
    fs_read_calls: AtomicU32,
}

impl CountingHostCapProxy {
    fn new(inner: Arc<dyn HostCapProxy>) -> Self {
        Self {
            inner,
            fs_read_calls: AtomicU32::new(0),
        }
    }

    fn count(&self) -> u32 {
        self.fs_read_calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl HostCapProxy for CountingHostCapProxy {
    async fn fs_read(&self, req: HostFsReadRequest) -> Result<HostFsReadResponse, SdkError> {
        self.fs_read_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.fs_read(req).await
    }

    async fn fs_list(&self, req: HostFsListRequest) -> Result<HostFsListResponse, SdkError> {
        self.inner.fs_list(req).await
    }
}

#[tokio::test]
async fn test_valid_brokered_fs_read_succeeds() {
    let (_dir, epochs, broker, _root_handle) = setup_confined_broker();
    let host = shared_host_with_config(WasmComponentConfig::default());

    // 1. Discover exported tools via list_tools() (runs with zero host caps!).
    let descriptors = host.list_tools().await.expect("list_tools must succeed");
    let names: Vec<&str> = descriptors
        .iter()
        .map(|descriptor| descriptor.name.as_str())
        .collect();
    assert!(names.contains(&"wasm_read_file"));
    assert!(names.contains(&"wasm_infinite_loop"));
    assert!(names.contains(&"wasm_memory_bomb"));
    assert!(names.contains(&"wasm_host_call_spam"));
    assert!(names.contains(&"wasm_direct_fs_probe"));
    assert!(names.contains(&"wasm_oversized_output"));

    // 2. Direct WasmComponentHost::invoke authorized brokered read.
    let live = epochs.current();
    let ctx = WasmInvocationContext::new(
        broker.clone(),
        live.lease_epoch,
        live.policy_epoch,
        live.capability_epoch,
    )
    .with_granted_capabilities(workspace_fs_read_grant());
    let resp = host
        .invoke(
            "wasm_read_file",
            serde_json::json!({
                "root_handle": "workspace-root",
                "rel_path": "hello.txt"
            })
            .to_string(),
            ctx,
        )
        .await
        .expect("authorized wasm_read_file must succeed");

    assert!(!resp.is_error);
    assert_eq!(resp.content_text, "Hello from ConfinedComponent!\n");
    assert_eq!(resp.host_calls_made, 1);
    assert!(resp.fuel_consumed > 0);
    let details: serde_json::Value =
        serde_json::from_str(&resp.details_json).expect("valid details_json");
    assert_eq!(details["bytes_read"], 30);
    assert_eq!(details["total_size"], 30);
    assert_eq!(details["truncated"], false);

    // 3. Offset + bounded truncated read via oms_sdk::Tool adapter (WasmComponentTool).
    let tools = host.load_tools().await.expect("load_tools must succeed");
    let read_tool = tools
        .into_iter()
        .find(|tool| tool.descriptor().tool_id == "wasm_read_file")
        .expect("wasm_read_file tool adapter must exist");

    let inv = make_tool_invocation(
        "wasm_read_file",
        serde_json::json!({
            "root_handle": "workspace-root",
            "rel_path": "nested/data.txt",
            "offset": 4,
            "max_bytes": 6
        }),
        live.lease_epoch,
        live.policy_epoch,
        live.capability_epoch,
    );
    let tool_ctx = ToolExecutionContext {
        host_caps: broker.clone(),
        progress: ProgressReporter::noop(LogicalCallId::new(1)),
        cancel: CancelSignal::never(),
        earlier_settled: oms_sdk::EarlierSettled::default(),
    };
    let tool_out = read_tool
        .execute(inv, tool_ctx)
        .await
        .expect("WasmComponentTool::execute must succeed");

    assert!(!tool_out.is_error);
    assert_eq!(
        tool_out.content_blocks,
        vec![ContentBlock::Text {
            text: "456789".to_owned()
        }]
    );
    assert_eq!(tool_out.details_json["bytes_read"], 6);
    assert_eq!(tool_out.details_json["total_size"], 16);
    assert_eq!(tool_out.details_json["truncated"], true);
}

#[tokio::test]
async fn test_unauthorized_fs_and_stale_lease_denied() {
    let (_dir, epochs, broker, root_handle) = setup_confined_broker();
    let host = shared_host_with_config(WasmComponentConfig::default());
    let live = epochs.current();

    // 1. Unknown root handle denied by broker.
    let err = host
        .invoke(
            "wasm_read_file",
            serde_json::json!({
                "root_handle": "unregistered-root",
                "rel_path": "hello.txt"
            })
            .to_string(),
            WasmInvocationContext::new(
                broker.clone(),
                live.lease_epoch,
                live.policy_epoch,
                live.capability_epoch,
            ),
        )
        .await
        .expect_err("unknown root handle must be denied");
    assert!(
        err.is_capability_denied(),
        "expected capability denied, got: {err:?}"
    );

    // 2. Path traversal & absolute paths denied fail-closed.
    for bad_path in [
        "../secret.txt",
        "/etc/passwd",
        "nested/../../secret.txt",
        "a\\b",
    ] {
        let err = host
            .invoke(
                "wasm_read_file",
                serde_json::json!({
                    "root_handle": "workspace-root",
                    "rel_path": bad_path
                })
                .to_string(),
                WasmInvocationContext::new(
                    broker.clone(),
                    live.lease_epoch,
                    live.policy_epoch,
                    live.capability_epoch,
                ),
            )
            .await
            .expect_err("traversal or absolute path must be denied");
        assert!(
            matches!(err, WasmHostError::GuestError { .. }),
            "expected GuestError for {bad_path:?}, got: {err:?}"
        );
        let sdk_err = err.into_sdk_error();
        assert!(
            matches!(
                sdk_err,
                SdkError::Contract(_) | SdkError::CapabilityDenied(_)
            ),
            "expected Contract or CapabilityDenied for {bad_path:?}, got: {sdk_err:?}"
        );
    }

    // 3. Symlink escape inside authorized root denied by openat2 ConfinedFsCapBroker.
    #[cfg(unix)]
    {
        let err = host
            .invoke(
                "wasm_read_file",
                serde_json::json!({
                    "root_handle": "workspace-root",
                    "rel_path": "escape_link.txt"
                })
                .to_string(),
                WasmInvocationContext::new(
                    broker.clone(),
                    live.lease_epoch,
                    live.policy_epoch,
                    live.capability_epoch,
                )
                .with_granted_capabilities(workspace_fs_read_grant()),
            )
            .await
            .expect_err("symlink escape must be denied");
        assert!(
            err.is_capability_denied(),
            "expected capability denied on symlink escape, got: {err:?}"
        );
    }

    // 4. Advance lease_epoch -> stale lease_epoch rejected at broker pre-I/O boundary!
    let stale_lease = live.lease_epoch;
    let new_lease = epochs.bump_lease().expect("bump lease_epoch");
    assert!(new_lease > stale_lease);

    let err = host
        .invoke(
            "wasm_read_file",
            serde_json::json!({
                "root_handle": "workspace-root",
                "rel_path": "hello.txt"
            })
            .to_string(),
            WasmInvocationContext::new(
                broker.clone(),
                stale_lease,
                live.policy_epoch,
                live.capability_epoch,
            )
            .with_granted_capabilities(workspace_fs_read_grant()),
        )
        .await
        .expect_err("stale lease_epoch must be rejected");
    assert!(
        err.is_stale_epoch(),
        "expected stale epoch error, got: {err:?}"
    );

    // Also verify stale lease surfaces as SdkError::StaleEpoch through WasmComponentTool.
    let read_tool = host
        .load_tools()
        .await
        .expect("load tools")
        .into_iter()
        .find(|tool| tool.descriptor().tool_id == "wasm_read_file")
        .expect("wasm_read_file tool");
    let sdk_err = read_tool
        .execute(
            make_tool_invocation(
                "wasm_read_file",
                serde_json::json!({
                    "root_handle": "workspace-root",
                    "rel_path": "hello.txt"
                }),
                stale_lease,
                live.policy_epoch,
                live.capability_epoch,
            ),
            ToolExecutionContext {
                host_caps: broker.clone(),
                progress: ProgressReporter::noop(LogicalCallId::new(2)),
                cancel: CancelSignal::never(),
                earlier_settled: oms_sdk::EarlierSettled::default(),
            },
        )
        .await
        .expect_err("stale lease_epoch via Tool adapter must fail");
    assert!(
        matches!(sdk_err, SdkError::StaleEpoch(_)),
        "expected SdkError::StaleEpoch, got: {sdk_err:?}"
    );

    // 5. Revoking root handle immediately denies subsequent reads even with fresh epochs.
    assert!(broker.revoke_root(&root_handle));
    let err = host
        .invoke(
            "wasm_read_file",
            serde_json::json!({
                "root_handle": "workspace-root",
                "rel_path": "hello.txt"
            })
            .to_string(),
            WasmInvocationContext::new(
                broker.clone(),
                new_lease,
                live.policy_epoch,
                live.capability_epoch,
            )
            .with_granted_capabilities(workspace_fs_read_grant()),
        )
        .await
        .expect_err("revoked root handle must be denied");
    assert!(err.is_capability_denied());
}

#[tokio::test]
async fn test_zero_ambient_wasi_fs_authority() {
    let (dir, epochs, broker, _root_handle) = setup_confined_broker();
    let host = shared_host_with_config(WasmComponentConfig::default());
    let live = epochs.current();

    // A file that the host can read, so that the refusal below proves something.
    let probe_path = if cfg!(windows) {
        r"C:\Windows\win.ini"
    } else {
        "/etc/passwd"
    };
    assert!(
        std::fs::read_to_string(probe_path).is_ok(),
        "host must be able to read {probe_path} for non-vacuous confinement proof"
    );

    // 1. Direct std::fs::read_to_string of that file inside wasm32-wasip2 MUST FAIL.
    let resp = host
        .invoke(
            "wasm_direct_fs_probe",
            serde_json::json!({ "path": probe_path }).to_string(),
            WasmInvocationContext::new(
                broker.clone(),
                live.lease_epoch,
                live.policy_epoch,
                live.capability_epoch,
            ),
        )
        .await
        .expect("probe invocation itself must complete cleanly");

    assert!(
        resp.is_error,
        "direct WASI filesystem read of {probe_path} MUST fail; got: {resp:?}"
    );
    let details: serde_json::Value =
        serde_json::from_str(&resp.details_json).expect("parse details_json");
    assert_eq!(details["blocked"], true);
    assert_eq!(
        details["env_count"], 0,
        "guest must observe ZERO inherited host environment variables"
    );
    assert_eq!(resp.host_calls_made, 0);

    // 2. Direct WASI read of even an authorized workspace file by raw OS path MUST ALSO FAIL.
    let raw_workspace_file = dir.path().join("workspace/hello.txt");
    let resp2 = host
        .invoke(
            "wasm_direct_fs_probe",
            serde_json::json!({ "path": raw_workspace_file.to_string_lossy() }).to_string(),
            WasmInvocationContext::new(
                broker,
                live.lease_epoch,
                live.policy_epoch,
                live.capability_epoch,
            ),
        )
        .await
        .expect("probe invocation must complete");

    assert!(
        resp2.is_error,
        "direct WASI read of workspace file by raw host path MUST fail; got: {resp2:?}"
    );
    let details2: serde_json::Value =
        serde_json::from_str(&resp2.details_json).expect("parse details_json");
    assert_eq!(details2["blocked"], true);
}

#[tokio::test]
async fn test_fuel_exhaustion_traps_infinite_loop() {
    let (_dir, epochs, broker, _root_handle) = setup_confined_broker();
    let config = WasmComponentConfig::default()
        .with_max_fuel(500_000)
        .with_max_execution_duration(Duration::from_secs(5));
    let host = shared_host_with_config(config);
    let live = epochs.current();

    let started = Instant::now();
    let err = host
        .invoke(
            "wasm_infinite_loop",
            "{}",
            WasmInvocationContext::new(
                broker.clone(),
                live.lease_epoch,
                live.policy_epoch,
                live.capability_epoch,
            ),
        )
        .await
        .expect_err("infinite loop must trap on fuel exhaustion");
    let elapsed = started.elapsed();

    assert_eq!(err, WasmHostError::FuelExhausted { max_fuel: 500_000 });
    assert!(
        elapsed < Duration::from_secs(2),
        "fuel exhaustion trap must complete rapidly, took {elapsed:?}"
    );
}

#[tokio::test]
async fn test_memory_limit_traps_memory_bomb() {
    let (_dir, epochs, broker, _root_handle) = setup_confined_broker();
    let mem_limit = 4 * 1024 * 1024; // 4 MiB cap
    let config = WasmComponentConfig::default()
        .with_max_fuel(50_000_000)
        .with_max_memory_bytes(mem_limit)
        .with_max_execution_duration(Duration::from_secs(5));
    let host = shared_host_with_config(config);
    let live = epochs.current();

    let err = host
        .invoke(
            "wasm_memory_bomb",
            serde_json::json!({ "megabytes": 32 }).to_string(),
            WasmInvocationContext::new(
                broker,
                live.lease_epoch,
                live.policy_epoch,
                live.capability_epoch,
            ),
        )
        .await
        .expect_err("memory bomb must trap on StoreLimitsBuilder memory cap");

    match err {
        WasmHostError::MemoryLimitExceeded {
            requested_bytes,
            limit_bytes,
        } => {
            assert_eq!(limit_bytes, mem_limit);
            assert!(
                requested_bytes > limit_bytes,
                "requested_bytes ({requested_bytes}) should exceed limit_bytes ({limit_bytes})"
            );
        }
        other => panic!("expected WasmHostError::MemoryLimitExceeded, got: {other:?}"),
    }
}

#[tokio::test]
async fn test_host_call_quota_traps_spam() {
    let (_dir, epochs, broker, _root_handle) = setup_confined_broker();
    let spy = Arc::new(CountingHostCapProxy::new(broker));
    let config = WasmComponentConfig::default()
        .with_max_host_calls(3)
        .with_max_fuel(20_000_000);
    let host = shared_host_with_config(config);
    let live = epochs.current();

    let err = host
        .invoke(
            "wasm_host_call_spam",
            serde_json::json!({
                "count": 20,
                "root_handle": "workspace-root",
                "rel_path": "hello.txt"
            })
            .to_string(),
            WasmInvocationContext::new(
                spy.clone(),
                live.lease_epoch,
                live.policy_epoch,
                live.capability_epoch,
            )
            .with_granted_capabilities(workspace_fs_read_grant()),
        )
        .await
        .expect_err("host-call spam must trap on HostCallQuotaExceeded");

    assert_eq!(
        err,
        WasmHostError::HostCallQuotaExceeded { max_host_calls: 3 }
    );
    assert_eq!(
        spy.count(),
        3,
        "broker must receive at most max_host_calls (3) calls before guest is trapped"
    );
}

#[tokio::test]
async fn test_output_cap_rejects_oversized_response() {
    let (_dir, epochs, broker, _root_handle) = setup_confined_broker();
    let output_cap = 4096;
    let config = WasmComponentConfig::default().with_max_output_bytes(output_cap);
    let host = shared_host_with_config(config);
    let live = epochs.current();

    // 1. Response exceeding cap is deterministically rejected.
    let err = host
        .invoke(
            "wasm_oversized_output",
            serde_json::json!({ "size_bytes": 16_384 }).to_string(),
            WasmInvocationContext::new(
                broker.clone(),
                live.lease_epoch,
                live.policy_epoch,
                live.capability_epoch,
            ),
        )
        .await
        .expect_err("oversized response must be rejected");

    match err {
        WasmHostError::OutputLimitExceeded {
            actual_bytes,
            limit_bytes,
        } => {
            assert_eq!(limit_bytes, output_cap);
            assert!(actual_bytes >= 16_384);
        }
        other => panic!("expected WasmHostError::OutputLimitExceeded, got: {other:?}"),
    }

    // 2. Response within cap succeeds cleanly.
    let ok = host
        .invoke(
            "wasm_oversized_output",
            serde_json::json!({ "size_bytes": 1024 }).to_string(),
            WasmInvocationContext::new(
                broker,
                live.lease_epoch,
                live.policy_epoch,
                live.capability_epoch,
            ),
        )
        .await
        .expect("response within cap must succeed");
    assert_eq!(ok.content_text.len(), 1024);
}

#[tokio::test]
async fn test_epoch_deadline_interrupts_stall() {
    let (_dir, epochs, broker, _root_handle) = setup_confined_broker();
    let timeout = Duration::from_millis(60);
    // Give massive fuel so the infinite loop is guaranteed to hit epoch deadline rather than fuel!
    let config = WasmComponentConfig::default()
        .with_max_fuel(u64::MAX / 2)
        .with_max_execution_duration(timeout)
        .with_epoch_tick_interval(Duration::from_millis(10));
    let host = shared_host_with_config(config);
    let live = epochs.current();

    let started = Instant::now();
    let err = host
        .invoke(
            "wasm_infinite_loop",
            "{}",
            WasmInvocationContext::new(
                broker.clone(),
                live.lease_epoch,
                live.policy_epoch,
                live.capability_epoch,
            ),
        )
        .await
        .expect_err("stalled infinite loop must be interrupted by epoch deadline");
    let elapsed = started.elapsed();

    assert_eq!(err, WasmHostError::ExecutionTimedOut { timeout });
    assert!(
        elapsed < Duration::from_secs(2),
        "epoch deadline interruption should fire promptly (~60-120ms), took {elapsed:?}"
    );

    // WasmComponentTool::execute must preserve SdkError::TimedOut (NOT SdkError::Internal)!
    let tools = host.load_tools().await.expect("load_tools");
    let loop_tool = tools
        .into_iter()
        .find(|tool| tool.descriptor().tool_id == "wasm_infinite_loop")
        .expect("wasm_infinite_loop tool");
    let inv = make_tool_invocation(
        "wasm_infinite_loop",
        serde_json::json!({}),
        live.lease_epoch,
        live.policy_epoch,
        live.capability_epoch,
    );
    let ctx = ToolExecutionContext {
        host_caps: broker.clone(),
        progress: ProgressReporter::noop(LogicalCallId::new(1)),
        cancel: CancelSignal::never(),
        earlier_settled: oms_sdk::EarlierSettled::default(),
    };
    let tool_err = loop_tool
        .execute(inv, ctx)
        .await
        .expect_err("timed-out WasmComponentTool::execute must fail");
    assert!(
        matches!(tool_err, SdkError::TimedOut(_)),
        "expected SdkError::TimedOut, got {tool_err:?}"
    );
}

#[tokio::test]
async fn test_cancel_signal_interrupts_spinning_guest() {
    let (_dir, epochs, broker, _root_handle) = setup_confined_broker();
    let config = WasmComponentConfig::default()
        .with_max_fuel(u64::MAX / 2)
        .with_max_execution_duration(Duration::from_secs(5))
        .with_epoch_tick_interval(Duration::from_millis(10));
    let host = shared_host_with_config(config);
    let live = epochs.current();

    let (cancel_tx, cancel_signal) = CancelSignal::channel();
    // Trigger cancellation after 30ms from an independent OS thread so it fires even on current_thread runtime.
    let cancel_thread = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(30));
        let _ = cancel_tx.send(true);
    });

    let err = host
        .invoke(
            "wasm_infinite_loop",
            "{}",
            WasmInvocationContext::new(
                broker,
                live.lease_epoch,
                live.policy_epoch,
                live.capability_epoch,
            )
            .with_cancel(cancel_signal),
        )
        .await
        .expect_err("cancelled guest must trap with Cancelled");
    let _ = cancel_thread.join();

    assert_eq!(err, WasmHostError::Cancelled);
}

#[tokio::test]
async fn test_missing_authorization_binding_fails_closed() {
    let (_dir, _epochs, broker, _root_handle) = setup_confined_broker();
    let host = shared_host_with_config(WasmComponentConfig::default());
    let spy = Arc::new(CountingHostCapProxy::new(broker));

    let inv_without_binding = ToolInvocation {
        logical_call_id: LogicalCallId::new(99),
        tool_id: "wasm_read_file".to_owned(),
        arguments_json: serde_json::json!({
            "root_handle": "workspace-root",
            "rel_path": "hello.txt"
        }),
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities: workspace_fs_read_grant(),
    };

    // 1. WasmInvocationContext::from_tool_invocation MUST fail closed when binding is None.
    let ctx_err = WasmInvocationContext::from_tool_invocation(
        &inv_without_binding,
        spy.clone(),
        CancelSignal::never(),
    )
    .err()
    .expect("binding: None must fail closed");
    assert_eq!(ctx_err, WasmHostError::MissingAuthorizationBinding);
    assert!(ctx_err.is_capability_denied());

    // 2. WasmComponentTool::execute MUST map MissingAuthorizationBinding to CapabilityDenied
    //    and NEVER call the broker.
    let read_tool = host
        .load_tools()
        .await
        .expect("load_tools")
        .into_iter()
        .find(|tool| tool.descriptor().tool_id == "wasm_read_file")
        .expect("wasm_read_file");
    let sdk_err = read_tool
        .execute(
            inv_without_binding,
            ToolExecutionContext {
                host_caps: spy.clone(),
                progress: ProgressReporter::noop(LogicalCallId::new(99)),
                cancel: CancelSignal::never(),
                earlier_settled: oms_sdk::EarlierSettled::default(),
            },
        )
        .await
        .expect_err("binding: None through WasmComponentTool must fail closed");
    assert!(
        matches!(sdk_err, SdkError::CapabilityDenied(_)),
        "expected CapabilityDenied, got {sdk_err:?}"
    );
    assert_eq!(
        spy.count(),
        0,
        "broker must NEVER be invoked when AuthorizationBinding is missing"
    );
}

#[tokio::test]
async fn test_ungranted_fs_read_fails_closed_before_broker() {
    let (_dir, epochs, broker, root_handle) = setup_confined_broker();
    let host = shared_host_with_config(WasmComponentConfig::default());
    let live = epochs.current();

    // 1. Empty granted_capabilities denies fs_read before touching broker.
    let spy = Arc::new(CountingHostCapProxy::new(broker.clone()));
    let err = host
        .invoke(
            "wasm_read_file",
            serde_json::json!({
                "root_handle": "workspace-root",
                "rel_path": "hello.txt"
            })
            .to_string(),
            WasmInvocationContext::new(
                spy.clone(),
                live.lease_epoch,
                live.policy_epoch,
                live.capability_epoch,
            ),
        )
        .await
        .expect_err("ungranted fs_read must fail closed");
    assert!(
        err.is_capability_denied(),
        "expected capability denied, got {err:?}"
    );
    assert_eq!(spy.count(), 0, "broker must not be called without grant");

    // 2. Subpath / allow_subdirectories / extension / max_read_bytes constraints are all enforced before broker.
    let restricted_grant = vec![CapabilitySpec::FsRead {
        root_handle: root_handle.clone(),
        subpath: Some(RelativeResourcePath::parse("nested").unwrap()),
        constraints: FsConstraints {
            max_read_bytes: Some(8),
            allowed_extensions: vec!["txt".to_owned()],
            allow_subdirectories: false,
            allow_list_dir: false,
        },
    }];

    // 2a. Outside granted subpath ("hello.txt" vs "nested").
    let err_outside = host
        .invoke(
            "wasm_read_file",
            serde_json::json!({
                "root_handle": "workspace-root",
                "rel_path": "hello.txt",
                "max_bytes": 4
            })
            .to_string(),
            WasmInvocationContext::new(
                spy.clone(),
                live.lease_epoch,
                live.policy_epoch,
                live.capability_epoch,
            )
            .with_granted_capabilities(restricted_grant.clone()),
        )
        .await
        .expect_err("read outside granted subpath must fail closed");
    assert!(err_outside.is_capability_denied());
    assert_eq!(spy.count(), 0);

    // 2b. Over max_read_bytes budget (16 > 8).
    let err_over_budget = host
        .invoke(
            "wasm_read_file",
            serde_json::json!({
                "root_handle": "workspace-root",
                "rel_path": "nested/data.txt",
                "max_bytes": 16
            })
            .to_string(),
            WasmInvocationContext::new(
                spy.clone(),
                live.lease_epoch,
                live.policy_epoch,
                live.capability_epoch,
            )
            .with_granted_capabilities(restricted_grant.clone()),
        )
        .await
        .expect_err("over-budget read must fail closed");
    assert!(err_over_budget.is_capability_denied());
    assert_eq!(spy.count(), 0);

    // 2c. Root-only grant (`subpath: None, allow_subdirectories: false`) denies nested path before broker.
    let flat_root_grant = vec![CapabilitySpec::FsRead {
        root_handle: root_handle.clone(),
        subpath: None,
        constraints: FsConstraints {
            allow_subdirectories: false,
            ..FsConstraints::default()
        },
    }];
    let err_nested = host
        .invoke(
            "wasm_read_file",
            serde_json::json!({
                "root_handle": "workspace-root",
                "rel_path": "nested/data.txt",
                "max_bytes": 6
            })
            .to_string(),
            WasmInvocationContext::new(
                spy.clone(),
                live.lease_epoch,
                live.policy_epoch,
                live.capability_epoch,
            )
            .with_granted_capabilities(flat_root_grant),
        )
        .await
        .expect_err("nested path must fail closed when allow_subdirectories = false");
    assert!(err_nested.is_capability_denied());
    assert_eq!(spy.count(), 0);

    // 2d. Within subpath, extension, and max_read_bytes succeeds cleanly.
    let ok = host
        .invoke(
            "wasm_read_file",
            serde_json::json!({
                "root_handle": "workspace-root",
                "rel_path": "nested/data.txt",
                "max_bytes": 6
            })
            .to_string(),
            WasmInvocationContext::new(
                spy.clone(),
                live.lease_epoch,
                live.policy_epoch,
                live.capability_epoch,
            )
            .with_granted_capabilities(restricted_grant),
        )
        .await
        .expect("compliant read inside constrained grant must succeed");
    assert_eq!(ok.content_text, "012345");
    assert_eq!(spy.count(), 1);
}

#[tokio::test]
async fn test_stale_epoch_error_scrubs_live_epoch_digits() {
    let (_dir, epochs, broker, _root_handle) = setup_confined_broker();
    let host = shared_host_with_config(WasmComponentConfig::default());
    let stale_live = epochs.current();

    // Advance lease_epoch multiple times to a distinctive multi-digit live value.
    let mut current_lease = stale_live.lease_epoch;
    for _ in 0..36 {
        current_lease = epochs.bump_lease().expect("bump lease");
    }
    let live_digits = current_lease.as_u64().to_string();
    assert_eq!(live_digits, "37");

    let err = host
        .invoke(
            "wasm_read_file",
            serde_json::json!({
                "root_handle": "workspace-root",
                "rel_path": "hello.txt"
            })
            .to_string(),
            WasmInvocationContext::new(
                broker,
                stale_live.lease_epoch,
                stale_live.policy_epoch,
                stale_live.capability_epoch,
            )
            .with_granted_capabilities(workspace_fs_read_grant()),
        )
        .await
        .expect_err("stale lease must fail");

    assert!(err.is_stale_epoch(), "expected stale epoch, got {err:?}");
    let display = err.to_string();
    assert!(
        display.contains("stale authorization epoch"),
        "expected scrubbed stale epoch message, got: {display}"
    );
    assert!(
        !display.contains(&live_digits),
        "live epoch digits '{live_digits}' MUST NOT leak to Wasm guest: {display}"
    );
    assert!(
        !display.chars().any(|character| character.is_ascii_digit()),
        "stale epoch error returned to Wasm guest MUST contain zero epoch digits: {display}"
    );
}

#[tokio::test]
async fn test_oversized_guest_err_message_trips_output_limit_exceeded() {
    let (_dir, epochs, broker, _root_handle) = setup_confined_broker();
    let output_cap = 2048;
    let config = WasmComponentConfig::default().with_max_output_bytes(output_cap);
    let host = shared_host_with_config(config);
    let live = epochs.current();

    // Trigger guest's `Err(format!("unknown wasm tool '{unknown}'"))` branch with an
    // oversized error message (> max_output_bytes).
    let oversized_tool_name = "e".repeat(8192);
    let err = host
        .invoke(
            oversized_tool_name,
            "{}",
            WasmInvocationContext::new(
                broker,
                live.lease_epoch,
                live.policy_epoch,
                live.capability_epoch,
            ),
        )
        .await
        .expect_err("oversized guest Err(message) must trip OutputLimitExceeded");

    match err {
        WasmHostError::OutputLimitExceeded {
            actual_bytes,
            limit_bytes,
        } => {
            assert_eq!(limit_bytes, output_cap);
            assert!(actual_bytes > 8192);
        }
        other => panic!("expected OutputLimitExceeded for oversized Err(message), got: {other:?}"),
    }
}

/// The runtime registers no tool without a name. If the component were not refused here, its other
/// tools would already be registered by then.
#[test]
fn a_tool_with_a_blank_name_is_refused() {
    let host = shared_host_with_config(WasmComponentConfig::default());
    for name in ["", " ", "\u{3000}"] {
        let descriptor = WasmToolDescriptor {
            name: name.to_owned(),
            description: String::new(),
            input_schema_json: "{}".to_owned(),
        };
        let tool =
            WasmComponentTool::from_wit_descriptor_with_caps(host.clone(), &descriptor, Vec::new());
        assert!(
            matches!(tool, Err(WasmHostError::InvalidToolDescriptor { .. })),
            "{name:?}"
        );
    }
}

struct BlockingHostCapProxy {
    entered: Arc<tokio::sync::Notify>,
}

#[async_trait]
impl HostCapProxy for BlockingHostCapProxy {
    async fn fs_read(&self, _req: HostFsReadRequest) -> Result<HostFsReadResponse, SdkError> {
        self.entered.notify_one();
        std::future::pending().await
    }

    async fn fs_list(&self, _req: HostFsListRequest) -> Result<HostFsListResponse, SdkError> {
        self.entered.notify_one();
        std::future::pending().await
    }
}

#[tokio::test]
async fn invoke_cancels_while_suspended_in_async_host_call() {
    let config = WasmComponentConfig::default()
        .with_max_execution_duration(Duration::from_millis(600))
        .with_epoch_tick_interval(Duration::from_millis(10));
    let host = shared_host_with_config(config);

    let entered = Arc::new(tokio::sync::Notify::new());
    let proxy = Arc::new(BlockingHostCapProxy {
        entered: Arc::clone(&entered),
    });
    let (cancel_tx, cancel_signal) = CancelSignal::channel();
    let cancel_task = tokio::spawn(async move {
        entered.notified().await;
        tokio::time::sleep(Duration::from_millis(25)).await;
        let _ = cancel_tx.send(true);
    });

    let started = Instant::now();
    let err = host
        .invoke(
            "wasm_read_file",
            serde_json::json!({
                "root_handle": "workspace-root",
                "rel_path": "hello.txt"
            })
            .to_string(),
            WasmInvocationContext::new(
                proxy,
                LeaseEpoch::initial(),
                PolicyEpoch::initial(),
                CapabilityEpoch::initial(),
            )
            .with_cancel(cancel_signal)
            .with_granted_capabilities(workspace_fs_read_grant()),
        )
        .await
        .expect_err("cancelled async host call must fail with Cancelled");
    let _ = cancel_task.await;

    assert_eq!(err, WasmHostError::Cancelled);
    assert!(
        started.elapsed() < Duration::from_millis(400),
        "cancellation should abort promptly instead of waiting for timeout, took {:?}",
        started.elapsed()
    );
}
