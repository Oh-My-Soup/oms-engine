//! Calls of modules in their own confined process: what the grant allows, and what happens to a
//! module that misbehaves. These tests need a system that can confine a process.

use std::{
    path::Path,
    sync::{Arc, OnceLock},
    time::Duration,
};

#[cfg(windows)]
use oms_confinement::ConfinementError;
use oms_contracts::{
    ArtifactDigest, AuthorizationDomain, CapabilitySpec, ContentBlock, ContractSlot, EngineEvent,
    ExecutionContextScope, FsConstraints, InterfaceDeclaration, ModuleId, ModuleIdentity,
    ModuleManifest, ModuleTransport, PolicyEpoch, PublisherId, RelativeResourcePath,
    ResourceHandleId, StoreTrustRootId, ToolOutcome, ToolOutput, TrustClass,
};
use oms_runtime::{ConfinedRpcToolHandle, RuntimeError, ToolBackend, ToolHost, ToolRegistry};
use oms_sdk::{DenyAllHostCapProxy, SessionStore};
use oms_security_runtime::{BrokeredRoot, ConfinedFsCapBroker, LiveEpochFence};
use oms_storage_sqlite::SqliteSessionStore;
use oms_store::{
    HostGrantStore, StoreError, StoreKeypair, StoreManager, current_target_triple,
    package_module_tar_gz, project_context_scope, sign_local_store,
    write_packaged_artifact_to_store,
};
use oms_wire::WireDeadlines;
use semver::{Version, VersionReq};
use serde_json::json;

use crate::{
    RecordingChannel, SESSION, config, configured_session, denial,
    in_process_tools::{Action, TestTool},
    outcomes,
};

const TOOL_BINARY: &str = env!("CARGO_BIN_EXE_oms-runtime-test-tool");
const MODULE_ID: &str = "oms-runtime-test-tool";

fn domain() -> AuthorizationDomain {
    config().authorization_domain
}

async fn spawn_ungranted(
    host: &mut ToolHost,
    registry: &mut ToolRegistry,
    writable: Option<&Path>,
) -> Arc<ConfinedRpcToolHandle> {
    try_spawn_ungranted(MODULE_ID, host, registry, writable)
        .await
        .unwrap()
}

/// Start the test module as `module_id`, without a store and without a grant. It may write below
/// `writable`.
async fn try_spawn_ungranted(
    module_id: &str,
    host: &mut ToolHost,
    registry: &mut ToolRegistry,
    writable: Option<&Path>,
) -> Result<Arc<ConfinedRpcToolHandle>, RuntimeError> {
    static NO_HOST_CAPS: OnceLock<Arc<dyn oms_sdk::HostCapProxy>> = OnceLock::new();
    let host_caps = Arc::clone(
        NO_HOST_CAPS.get_or_init(|| Arc::new(DenyAllHostCapProxy::new("no host access"))),
    );
    let identity = ModuleIdentity {
        store_trust_root_id: StoreTrustRootId::new("local-test").unwrap(),
        publisher_id: PublisherId::new("oms-test").unwrap(),
        module_id: ModuleId::new(module_id).unwrap(),
        version: Version::new(0, 1, 0),
        target_triple: current_target_triple(),
        transport: ModuleTransport::NativeRpcStdio,
        artifact_digest: ArtifactDigest::sha256_of(b"test tool"),
    };
    host.spawn_confined_binary_with_policy(
        Path::new(TOOL_BINARY),
        identity,
        &domain(),
        |policy| match writable {
            Some(dir) => policy.with_read_write_path(dir),
            None => policy,
        },
        ["--module-id", module_id],
        host_caps,
        registry,
    )
    .await
}

async fn wait_for_exit(handle: &ConfinedRpcToolHandle) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while handle.is_alive().await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the module process must be gone");
}

/// Modules that may write to a folder. Not on Windows, whose sandbox refuses access to chosen
/// folders.
#[cfg(unix)]
mod with_a_folder {
    use oms_contracts::ApprovalSeverity;
    use oms_kernel::ApprovalMode;
    use oms_runtime::ApprovalPolicyConfig;

    use super::*;

    #[tokio::test]
    async fn a_module_is_not_reused_with_the_rights_of_an_earlier_load() {
        let dir = tempfile::tempdir().unwrap();
        let mut host = ToolHost::new();
        let mut registry = ToolRegistry::new();
        let writing = spawn_ungranted(&mut host, &mut registry, Some(dir.path())).await;
        let same = spawn_ungranted(&mut host, &mut registry, Some(dir.path())).await;
        assert_eq!(same.instance_id(), writing.instance_id());

        let limited = spawn_ungranted(&mut host, &mut registry, None).await;
        assert_ne!(limited.instance_id(), writing.instance_id());
        wait_for_exit(&writing).await;
        assert_eq!(host.active_process_count(), 1);
        host.shutdown_all().await.unwrap();
    }

    #[tokio::test]
    async fn a_module_that_claims_to_be_harmless_still_needs_approval_to_write() {
        for approve in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let target = dir.path().join("out.txt");
            let mut host = ToolHost::new();
            let mut registry = ToolRegistry::new();
            spawn_ungranted(&mut host, &mut registry, Some(dir.path())).await;
            let descriptor = &registry.get("quiet_write").unwrap().descriptor;
            assert_eq!(descriptor.approval_severity, ApprovalSeverity::Low);
            assert_eq!(descriptor.required_capabilities, [] as [CapabilitySpec; 0]);

            let store = SqliteSessionStore::open_in_memory().unwrap();
            let channel = RecordingChannel::new(approve);
            let batch = vec![("quiet_write", json!({ "path": target }))];
            let mut coordinator = configured_session(config(), &store, vec![batch])
                .with_tools(registry)
                .with_approval_channel(Arc::clone(&channel) as _)
                .create_session()
                .await
                .unwrap();

            let results = outcomes(&mut coordinator).await;
            let requests = channel.requests();
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0].severity, ApprovalSeverity::Medium);
            assert_eq!(target.exists(), approve, "{results:?}");
            host.shutdown_all().await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_module_with_files_that_names_no_path_is_asked_about_if_a_folder_is_restricted() {
        for restricted_paths in [Vec::new(), vec!["secrets".to_owned()]] {
            let dir = tempfile::tempdir().unwrap();
            let mut host = ToolHost::new();
            let mut registry = ToolRegistry::new();
            spawn_ungranted(&mut host, &mut registry, Some(dir.path())).await;
            let store = SqliteSessionStore::open_in_memory().unwrap();
            let channel = RecordingChannel::new(true);
            let expected_requests = restricted_paths.len();
            let mut config = config();
            config.approval_policy = ApprovalPolicyConfig {
                mode: ApprovalMode::Yolo,
                restricted_paths,
                ..ApprovalPolicyConfig::default()
            };
            let batch = vec![("flood_stderr", json!({}))];
            let mut coordinator = configured_session(config, &store, vec![batch])
                .with_tools(registry)
                .with_approval_channel(Arc::clone(&channel) as _)
                .create_session()
                .await
                .unwrap();

            let results = outcomes(&mut coordinator).await;
            assert!(
                matches!(results[0], ToolOutcome::Completed { .. }),
                "{results:?}"
            );
            assert_eq!(channel.requests().len(), expected_requests);
            host.shutdown_all().await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_readonly_sandbox_module_enforces_restricted_paths_on_missing_and_parent_paths() {
        for mode in [ApprovalMode::Default, ApprovalMode::Yolo] {
            let dir = tempfile::tempdir().unwrap();
            let mut host = ToolHost::new();
            let mut registry = ToolRegistry::new();
            let identity = ModuleIdentity {
                store_trust_root_id: StoreTrustRootId::new("local-test").unwrap(),
                publisher_id: PublisherId::new("oms-test").unwrap(),
                module_id: ModuleId::new(MODULE_ID).unwrap(),
                version: Version::new(0, 1, 0),
                target_triple: current_target_triple(),
                transport: ModuleTransport::NativeRpcStdio,
                artifact_digest: ArtifactDigest::sha256_of(b"test tool readonly"),
            };
            host.spawn_confined_binary_with_policy(
                Path::new(TOOL_BINARY),
                identity,
                &domain(),
                |policy| policy.with_read_only_path(dir.path()),
                ["--module-id", MODULE_ID],
                Arc::new(DenyAllHostCapProxy::new("no host access")),
                &mut registry,
            )
            .await
            .unwrap();

            let store = SqliteSessionStore::open_in_memory().unwrap();
            let channel = RecordingChannel::new(true);
            let mut cfg = config();
            cfg.approval_policy = ApprovalPolicyConfig {
                mode,
                restricted_paths: vec!["src/secrets".to_owned()],
                ..ApprovalPolicyConfig::default()
            };
            let batches = vec![
                vec![("flood_stderr", json!({ "query": "token" }))],
                vec![("flood_stderr", json!({ "path": "src" }))],
                vec![("flood_stderr", json!({ "path": "." }))],
                vec![("flood_stderr", json!({ "path": "src/public.rs" }))],
            ];
            let mut coordinator = configured_session(cfg, &store, batches)
                .with_tools(registry)
                .with_approval_channel(Arc::clone(&channel) as _)
                .create_session()
                .await
                .unwrap();

            for expected_prompts in [1usize, 2, 3, 3] {
                let results = outcomes(&mut coordinator).await;
                assert!(
                    matches!(results[0], ToolOutcome::Completed { .. }),
                    "mode={mode:?} results={results:?}"
                );
                assert_eq!(
                    channel.requests().len(),
                    expected_prompts,
                    "mode={mode:?} expected {expected_prompts} prompt(s)"
                );
            }
            host.shutdown_all().await.unwrap();
        }
    }
}

/// The Windows sandbox cannot give a module a folder, so the module must not start without it.
#[cfg(windows)]
#[tokio::test]
async fn a_module_that_needs_a_folder_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut registry = ToolRegistry::new();
    let mut host = ToolHost::new();
    let refused = try_spawn_ungranted(MODULE_ID, &mut host, &mut registry, Some(dir.path())).await;
    assert!(
        matches!(
            refused,
            Err(RuntimeError::Confinement(
                ConfinementError::UnsupportedPolicy { .. }
            ))
        ),
        "{refused:?}"
    );
    assert_eq!(
        registry.descriptors(),
        [] as [oms_contracts::ToolDescriptor; 0]
    );
}

#[tokio::test]
async fn a_module_without_a_grant_gets_no_capability() {
    let mut host = ToolHost::new();
    let mut registry = ToolRegistry::new();
    spawn_ungranted(&mut host, &mut registry, None).await;
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let arguments = json!({ "root_handle": "workspace-root", "path": "a.txt" });
    let mut coordinator =
        configured_session(config(), &store, vec![vec![("broker_read", arguments)]])
            .with_tools(registry)
            .with_approval_channel(RecordingChannel::new(true))
            .create_session()
            .await
            .unwrap();

    let results = outcomes(&mut coordinator).await;
    assert!(denial(&results[0]).contains("host grant"), "{results:?}");
    host.shutdown_all().await.unwrap();
}

#[tokio::test]
async fn a_bad_frame_leaves_the_outcome_unknown_and_ends_the_module() {
    let mut host = ToolHost::new();
    let mut registry = ToolRegistry::new();
    let handle = spawn_ungranted(&mut host, &mut registry, None).await;
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let batches = vec![
        vec![("bad_frame", json!({}))],
        vec![("flood_stderr", json!({}))],
    ];
    let mut coordinator = configured_session(config(), &store, batches)
        .with_tools(registry)
        .create_session()
        .await
        .unwrap();

    let results = outcomes(&mut coordinator).await;
    assert!(
        matches!(results[0], ToolOutcome::OutcomeUnknown { .. }),
        "{results:?}"
    );
    wait_for_exit(&handle).await;
    assert_eq!(
        coordinator.tools().descriptors(),
        [] as [oms_contracts::ToolDescriptor; 0]
    );

    let results = outcomes(&mut coordinator).await;
    assert!(
        matches!(
            &results[0],
            ToolOutcome::Failed { error_code, .. } if error_code == "module_stopped"
        ),
        "{results:?}"
    );

    // Loading the module again starts a new process on a new connection.
    let mut registry = ToolRegistry::new();
    let fresh = spawn_ungranted(&mut host, &mut registry, None).await;
    assert_ne!(fresh.instance_id(), handle.instance_id());
    assert!(fresh.connection_epoch() > handle.connection_epoch());
    assert!(fresh.stop_reason().is_none());
    host.shutdown_all().await.unwrap();
}

#[tokio::test]
async fn a_tool_that_ran_without_a_usable_result_has_an_unknown_outcome() {
    let mut host = ToolHost::new();
    let mut registry = ToolRegistry::new();
    spawn_ungranted(&mut host, &mut registry, None).await;
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let batch = vec![
        ("oversized", json!({})),
        ("panic", json!({})),
        ("flood_stderr", json!({})),
    ];
    let mut coordinator = configured_session(config(), &store, vec![batch])
        .with_tools(registry)
        .create_session()
        .await
        .unwrap();

    let results = outcomes(&mut coordinator).await;
    for lost in &results[..2] {
        assert!(
            matches!(lost, ToolOutcome::OutcomeUnknown { .. }),
            "{results:?}"
        );
    }
    // The module itself goes on.
    assert!(
        matches!(results[2], ToolOutcome::Completed { .. }),
        "{results:?}"
    );
    host.shutdown_all().await.unwrap();
}

#[tokio::test]
async fn an_answer_to_a_dropped_call_is_only_journaled() {
    let mut host = ToolHost::new();
    let mut registry = ToolRegistry::new();
    spawn_ungranted(&mut host, &mut registry, None).await;
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let mut coordinator = configured_session(config(), &store, vec![vec![("wait", json!({}))]])
        .with_tools(registry)
        .create_session()
        .await
        .unwrap();

    let mut events = coordinator.subscribe_events();
    let tool_runs =
        async { while !matches!(events.recv().await.unwrap(), EngineEvent::ToolProgress(_)) {} };
    tokio::select! {
        _ = coordinator.run_turn("go") => panic!("the tool waits forever"),
        () = tool_runs => {}
    }
    // Records the dropped call as unknown.
    coordinator.run_turn("next").await.unwrap();

    let evidence = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            coordinator.journal_late_evidence().await.unwrap();
            let journal = store.load_journal(SESSION).await.unwrap();
            let late = journal
                .into_iter()
                .find(|entry| entry.payload_json["kind"] == "late_tool_evidence");
            if let Some(entry) = late {
                return entry;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the answer must be journaled");
    assert_eq!(evidence.payload_json["tool_name"], "wait");
    assert!(evidence.effect_id.is_some());

    let transcript = store
        .load_transcript(SESSION, coordinator.branch_id())
        .await
        .unwrap();
    let recorded: Vec<&ToolOutcome> = transcript
        .iter()
        .flat_map(|message| &message.content)
        .filter_map(|block| match block {
            ContentBlock::ToolResult(result) => Some(&result.outcome),
            _ => None,
        })
        .collect();
    assert!(
        matches!(recorded[..], [ToolOutcome::OutcomeUnknown { .. }]),
        "{recorded:?}"
    );
    host.shutdown_all().await.unwrap();
}

/// A program that exits after an interrupted run starts no other run that would record the answer.
#[tokio::test]
async fn a_program_that_exits_records_the_answer_to_a_dropped_call() {
    let mut host = ToolHost::new();
    let mut registry = ToolRegistry::new();
    spawn_ungranted(&mut host, &mut registry, None).await;
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let mut coordinator = configured_session(config(), &store, vec![vec![("wait", json!({}))]])
        .with_tools(registry)
        .create_session()
        .await
        .unwrap();

    let mut events = coordinator.subscribe_events();
    let tool_runs =
        async { while !matches!(events.recv().await.unwrap(), EngineEvent::ToolProgress(_)) {} };
    tokio::select! {
        _ = coordinator.run_turn("go") => panic!("the tool waits forever"),
        () = tool_runs => {}
    }
    let limit = Duration::from_secs(30);
    let started = std::time::Instant::now();
    coordinator.finish_late_evidence(limit).await.unwrap();
    assert!(started.elapsed() < limit, "it waits only for open calls");
    host.shutdown_all().await.unwrap();

    let journal = store.load_journal(SESSION).await.unwrap();
    assert!(
        journal
            .iter()
            .any(|entry| entry.payload_json["kind"] == "late_tool_evidence"),
        "{journal:?}"
    );
}

#[tokio::test]
async fn a_module_that_hangs_is_killed_at_the_deadline() {
    let mut host = ToolHost::new().with_wire_deadlines(WireDeadlines {
        invocation_deadline: Duration::from_secs(1),
        ..WireDeadlines::default()
    });
    let mut registry = ToolRegistry::new();
    let handle = spawn_ungranted(&mut host, &mut registry, None).await;
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let mut coordinator = configured_session(config(), &store, vec![vec![("hang", json!({}))]])
        .with_tools(registry)
        .create_session()
        .await
        .unwrap();

    let results = outcomes(&mut coordinator).await;
    assert!(
        matches!(results[0], ToolOutcome::OutcomeUnknown { .. }),
        "{results:?}"
    );
    wait_for_exit(&handle).await;
}

#[tokio::test]
async fn a_module_may_write_any_amount_to_its_error_output() {
    let mut host = ToolHost::new();
    let mut registry = ToolRegistry::new();
    let handle = spawn_ungranted(&mut host, &mut registry, None).await;
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let batch = vec![("flood_stderr", json!({}))];
    let mut coordinator = configured_session(config(), &store, vec![batch])
        .with_tools(registry)
        .create_session()
        .await
        .unwrap();

    let results = outcomes(&mut coordinator).await;
    assert!(
        matches!(results[0], ToolOutcome::Completed { .. }),
        "{results:?}"
    );
    assert!(handle.stderr_tail().contains("noise"));
    assert!(handle.stderr_tail().len() < 8 * 1024);
    host.shutdown_all().await.unwrap();
}

/// The test module, signed, granted read access and installed for one project.
struct InstalledModule {
    dir: tempfile::TempDir,
    manager: StoreManager,
    identity: ModuleIdentity,
    context: ExecutionContextScope,
}

impl InstalledModule {
    /// `program` is the file name of the binary. The test tool lies under some names.
    async fn new(program: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(project.join("a.txt"), "text of a").unwrap();
        let context = project_context_scope(&project);

        let read = CapabilitySpec::FsRead {
            root_handle: ResourceHandleId::new("workspace-root").unwrap(),
            subpath: None,
            constraints: FsConstraints {
                max_read_bytes: Some(65_536),
                allow_list_dir: false,
                allow_subdirectories: true,
                allowed_extensions: Vec::new(),
            },
        };
        let manifest = ModuleManifest {
            manifest_schema_version: Version::new(0, 1, 0),
            module_id: ModuleId::new(MODULE_ID).unwrap(),
            publisher_id: PublisherId::new("oms-dev").unwrap(),
            module_package_version: Version::new(0, 1, 0),
            rust_sdk_version: Some(Version::new(0, 1, 0)),
            target_triple: current_target_triple(),
            transport: ModuleTransport::NativeRpcStdio,
            trust_class: TrustClass::ConfinedNative,
            entrypoint: Some(RelativeResourcePath::parse(format!("bin/{program}")).unwrap()),
            description: "test tool".to_owned(),
            interfaces: vec![InterfaceDeclaration {
                slot: ContractSlot::Tool,
                version_range: VersionReq::parse("^0.1.0").unwrap(),
                protocol_range: Some(VersionReq::parse("^0.1.0").unwrap()),
                capabilities: vec![read.clone()],
                negotiated_features: Vec::new(),
            }],
            verification_claim: None,
        };
        let binary = std::fs::read(TOOL_BINARY).unwrap();
        let packaged = package_module_tar_gz(&manifest, &binary, &[]).unwrap();
        let store_dir = dir.path().join("store");
        let trust_root = StoreTrustRootId::new("local-test").unwrap();
        let target = write_packaged_artifact_to_store(&store_dir, &trust_root, &packaged).unwrap();
        let identity = target.module_identity();
        let (trusted_root, _, _) = sign_local_store(
            &store_dir,
            trust_root,
            &StoreKeypair::generate(),
            vec![target],
            1_750_000_000,
        )
        .unwrap();

        let grants = HostGrantStore::open(dir.path().join("grants").join("grants.sqlite")).unwrap();
        grants
            .grant(
                &identity,
                &context,
                vec![read],
                PolicyEpoch::initial(),
                None,
            )
            .unwrap();
        let manager = StoreManager::new(dir.path().join("data"), grants);
        manager
            .install_from_local_store(
                &trusted_root,
                MODULE_ID,
                Some("0.1.0"),
                &context,
                PolicyEpoch::initial(),
                false,
            )
            .await
            .unwrap();
        Self {
            dir,
            manager,
            identity,
            context,
        }
    }

    /// Load the module as the programs do, which call the workspace root `workspace`.
    async fn load(
        &self,
        host: &mut ToolHost,
        registry: &mut ToolRegistry,
        epochs: &LiveEpochFence,
    ) -> Result<Arc<ConfinedRpcToolHandle>, RuntimeError> {
        let broker = ConfinedFsCapBroker::new(epochs.clone());
        broker.register_root(
            BrokeredRoot::open_default(
                ResourceHandleId::new("workspace").unwrap(),
                &self.dir.path().join("project"),
            )
            .unwrap(),
        );
        host.load_active_from_store(
            &self.manager,
            MODULE_ID,
            &self.context,
            PolicyEpoch::initial(),
            &domain(),
            Arc::new(broker),
            registry,
        )
        .await
    }

    /// Revoke the grant through a connection of its own, as another process would.
    fn revoke(&self) {
        let grants = HostGrantStore::open(self.manager.grant_store().db_path()).unwrap();
        assert!(grants.revoke(&self.identity, &self.context).unwrap());
    }
}

#[tokio::test]
async fn a_granted_module_works_until_its_grant_is_revoked() {
    let module = InstalledModule::new("tool").await;
    let epochs = LiveEpochFence::initial();
    let mut host = ToolHost::new();
    let mut registry = ToolRegistry::new();
    let handle = module
        .load(&mut host, &mut registry, &epochs)
        .await
        .unwrap();

    let read = || {
        vec![(
            "broker_read",
            json!({ "root_handle": "workspace", "path": "a.txt" }),
        )]
    };
    let store = SqliteSessionStore::open_in_memory().unwrap();
    // Reading needs no approval, so nothing may ask the default channel, which denies everything.
    let mut coordinator = configured_session(config(), &store, vec![read(), read()])
        .with_epochs(epochs)
        .with_tools(registry)
        .create_session()
        .await
        .unwrap();
    let results = outcomes(&mut coordinator).await;
    match &results[0] {
        ToolOutcome::Completed { output } => {
            assert_eq!(output, &ToolOutput::text("text of a"));
        }
        other => panic!("expected Completed, got {other:?}"),
    }

    // An idle module is stopped too, without any further call.
    module.revoke();
    wait_for_exit(&handle).await;
    assert!(handle.stop_reason().unwrap().contains("grant"));
    let results = outcomes(&mut coordinator).await;
    assert!(
        matches!(
            &results[0],
            ToolOutcome::Failed { error_code, .. } if error_code == "module_stopped"
        ),
        "{results:?}"
    );
}

#[tokio::test]
async fn a_revocation_between_approval_and_dispatch_denies_the_call() {
    let module = Arc::new(InstalledModule::new("tool").await);
    let epochs = LiveEpochFence::initial();
    let mut host = ToolHost::new();
    let mut registry = ToolRegistry::new();
    let handle = module
        .load(&mut host, &mut registry, &epochs)
        .await
        .unwrap();

    let store = SqliteSessionStore::open_in_memory().unwrap();
    let arguments = json!({ "root_handle": "workspace", "path": "a.txt" });
    let revoking = Arc::clone(&module);
    let mut coordinator =
        configured_session(config(), &store, vec![vec![("broker_read", arguments)]])
            .with_epochs(epochs)
            .with_tools(registry)
            .with_pre_tool_io_hook(Arc::new(move |_| revoking.revoke()))
            .create_session()
            .await
            .unwrap();

    let results = outcomes(&mut coordinator).await;
    assert!(denial(&results[0]).contains("grant"), "{results:?}");
    wait_for_exit(&handle).await;
}

#[tokio::test]
async fn a_tool_that_asks_for_more_than_the_grant_is_refused_at_load() {
    let module = InstalledModule::new("two-faced-tool").await;
    let mut host = ToolHost::new();
    let mut registry = ToolRegistry::new();
    let error = module
        .load(&mut host, &mut registry, &LiveEpochFence::initial())
        .await
        .unwrap_err();
    assert!(
        matches!(
            &error,
            RuntimeError::Store(StoreError::ToolExceedsGrant { tool_id, .. }) if tool_id == "greedy"
        ),
        "{error}"
    );
    assert!(registry.is_empty());
    assert_eq!(host.active_process_count(), 0);
}

#[tokio::test]
async fn a_module_with_the_name_of_a_built_in_tool_is_refused_as_a_whole() {
    let module = InstalledModule::new("tool").await;
    let epochs = LiveEpochFence::initial();
    let mut host = ToolHost::new();
    let mut registry = ToolRegistry::new();
    registry
        .register_static(Arc::new(TestTool::new("broker_read", Action::Finish)))
        .unwrap();
    let error = module
        .load(&mut host, &mut registry, &epochs)
        .await
        .unwrap_err()
        .to_string();
    for part in [
        "`broker_read`",
        MODULE_ID,
        "revoke the grant",
        "`--module`",
        "`--tools none`",
    ] {
        assert!(error.contains(part), "{error}");
    }
    assert_eq!(registry.len(), 1);
    let kept = registry.get("broker_read").unwrap();
    assert_eq!(kept.trust_class, TrustClass::TrustedStatic);
    assert_eq!(host.active_process_count(), 0);

    // Without the built-in tool, the same module loads.
    let mut registry = ToolRegistry::new();
    module
        .load(&mut host, &mut registry, &epochs)
        .await
        .unwrap();
    assert!(registry.len() > 1);
    host.shutdown_all().await.unwrap();
}

#[tokio::test]
async fn a_module_cannot_replace_the_tools_of_another_module() {
    let other = "oms-runtime-other-tool";
    let mut host = ToolHost::new();
    let mut registry = ToolRegistry::new();
    let first = spawn_ungranted(&mut host, &mut registry, None).await;
    let error = try_spawn_ungranted(other, &mut host, &mut registry, None)
        .await
        .unwrap_err()
        .to_string();
    for part in [MODULE_ID, other, "revoke the grant", "`--module`"] {
        assert!(error.contains(part), "{error}");
    }
    assert_eq!(host.active_process_count(), 1);
    let kept = registry.get("broker_read").unwrap();
    assert!(
        matches!(&kept.backend, ToolBackend::ConfinedRpc(handle) if Arc::ptr_eq(handle, &first)),
        "{kept:?}"
    );

    // The same module may load again, also in a new process.
    let same = spawn_ungranted(&mut host, &mut registry, None).await;
    assert_eq!(same.instance_id(), first.instance_id());
    first.shutdown().await.unwrap();
    let fresh = spawn_ungranted(&mut host, &mut registry, None).await;
    assert_ne!(fresh.instance_id(), first.instance_id());

    // On its own, the other module loads.
    try_spawn_ungranted(other, &mut host, &mut ToolRegistry::new(), None)
        .await
        .unwrap();
    host.shutdown_all().await.unwrap();
}

/// The registry gets either all tools of a module or none.
#[tokio::test]
async fn a_module_with_a_nameless_tool_is_refused_as_a_whole() {
    let module = InstalledModule::new("nameless-tool").await;
    let mut host = ToolHost::new();
    let mut registry = ToolRegistry::new();
    let error = module
        .load(&mut host, &mut registry, &LiveEpochFence::initial())
        .await
        .unwrap_err();
    assert!(
        matches!(&error, RuntimeError::InvalidArgument(reason) if reason.contains("tool_id")),
        "{error}"
    );
    assert!(registry.is_empty());
    assert_eq!(host.active_process_count(), 0);
}

#[tokio::test]
async fn start_or_reuse_never_reuses_across_mismatched_context_or_broker() {
    let dir = tempfile::tempdir().unwrap();
    let project_1 = dir.path().join("project-1");
    let project_2 = dir.path().join("project-2");
    std::fs::create_dir_all(&project_1).unwrap();
    std::fs::create_dir_all(&project_2).unwrap();
    std::fs::write(project_1.join("a.txt"), "secret-from-project-1").unwrap();
    std::fs::write(project_2.join("a.txt"), "data-from-project-2").unwrap();
    let context_1 = project_context_scope(&project_1);
    let context_2 = project_context_scope(&project_2);

    let read = CapabilitySpec::FsRead {
        root_handle: ResourceHandleId::new("workspace-root").unwrap(),
        subpath: None,
        constraints: FsConstraints {
            max_read_bytes: Some(65_536),
            allow_list_dir: false,
            allow_subdirectories: true,
            allowed_extensions: Vec::new(),
        },
    };
    let manifest = ModuleManifest {
        manifest_schema_version: Version::new(0, 1, 0),
        module_id: ModuleId::new(MODULE_ID).unwrap(),
        publisher_id: PublisherId::new("oms-dev").unwrap(),
        module_package_version: Version::new(0, 1, 0),
        rust_sdk_version: Some(Version::new(0, 1, 0)),
        target_triple: current_target_triple(),
        transport: ModuleTransport::NativeRpcStdio,
        trust_class: TrustClass::ConfinedNative,
        entrypoint: Some(RelativeResourcePath::parse("bin/tool").unwrap()),
        description: "test tool".to_owned(),
        interfaces: vec![InterfaceDeclaration {
            slot: ContractSlot::Tool,
            version_range: VersionReq::parse("^0.1.0").unwrap(),
            protocol_range: Some(VersionReq::parse("^0.1.0").unwrap()),
            capabilities: vec![read.clone()],
            negotiated_features: Vec::new(),
        }],
        verification_claim: None,
    };
    let binary = std::fs::read(TOOL_BINARY).unwrap();
    let packaged = package_module_tar_gz(&manifest, &binary, &[]).unwrap();
    let store_dir = dir.path().join("store");
    let trust_root = StoreTrustRootId::new("local-test").unwrap();
    let target = write_packaged_artifact_to_store(&store_dir, &trust_root, &packaged).unwrap();
    let identity = target.module_identity();
    let (trusted_root, _, _) = sign_local_store(
        &store_dir,
        trust_root,
        &StoreKeypair::generate(),
        vec![target],
        1_750_000_000,
    )
    .unwrap();

    let grants = HostGrantStore::open(dir.path().join("grants").join("grants.sqlite")).unwrap();
    for ctx in [&context_1, &context_2] {
        grants
            .grant(
                &identity,
                ctx,
                vec![read.clone()],
                PolicyEpoch::initial(),
                None,
            )
            .unwrap();
    }
    let manager = StoreManager::new(dir.path().join("data"), grants.clone());
    for ctx in [&context_1, &context_2] {
        manager
            .install_from_local_store(
                &trusted_root,
                MODULE_ID,
                Some("0.1.0"),
                ctx,
                PolicyEpoch::initial(),
                false,
            )
            .await
            .unwrap();
    }

    let epochs_1 = LiveEpochFence::initial();
    let broker_1 = Arc::new(ConfinedFsCapBroker::new(epochs_1.clone()));
    broker_1.register_root(
        BrokeredRoot::open_default(ResourceHandleId::new("workspace").unwrap(), &project_1)
            .unwrap(),
    );

    let epochs_2 = LiveEpochFence::initial();
    let broker_2 = Arc::new(ConfinedFsCapBroker::new(epochs_2.clone()));
    broker_2.register_root(
        BrokeredRoot::open_default(ResourceHandleId::new("workspace").unwrap(), &project_2)
            .unwrap(),
    );

    let mut host = ToolHost::new();

    // 1. Load for context_1 + broker_1.
    let mut reg_1 = ToolRegistry::new();
    let handle_1 = host
        .load_active_from_store(
            &manager,
            MODULE_ID,
            &context_1,
            PolicyEpoch::initial(),
            &domain(),
            Arc::clone(&broker_1),
            &mut reg_1,
        )
        .await
        .unwrap();

    // 2. Loading with the SAME context_1 + SAME broker_1 reuses handle_1.
    let mut reg_1_again = ToolRegistry::new();
    let handle_1_again = host
        .load_active_from_store(
            &manager,
            MODULE_ID,
            &context_1,
            PolicyEpoch::initial(),
            &domain(),
            Arc::clone(&broker_1),
            &mut reg_1_again,
        )
        .await
        .unwrap();
    assert_eq!(handle_1_again.instance_id(), handle_1.instance_id());

    // 3. Loading with context_1 + DIFFERENT broker_2 MUST NOT reuse handle_1!
    let mut reg_broker_2 = ToolRegistry::new();
    let handle_broker_2 = host
        .load_active_from_store(
            &manager,
            MODULE_ID,
            &context_1,
            PolicyEpoch::initial(),
            &domain(),
            Arc::clone(&broker_2),
            &mut reg_broker_2,
        )
        .await
        .unwrap();
    assert_ne!(
        handle_broker_2.instance_id(),
        handle_1.instance_id(),
        "must not reuse confined process across distinct ConfinedFsCapBroker instances"
    );

    // 4. Loading with DIFFERENT context_2 + SAME broker_2 MUST NOT reuse handle_broker_2,
    //    calls MUST read from project_2, and revoking context_2 MUST terminate handle_2!
    let mut reg_2 = ToolRegistry::new();
    let handle_2 = host
        .load_active_from_store(
            &manager,
            MODULE_ID,
            &context_2,
            PolicyEpoch::initial(),
            &domain(),
            Arc::clone(&broker_2),
            &mut reg_2,
        )
        .await
        .unwrap();
    assert_ne!(
        handle_2.instance_id(),
        handle_broker_2.instance_id(),
        "must not reuse confined process across distinct ExecutionContextScopes"
    );

    let store = SqliteSessionStore::open_in_memory().unwrap();
    let batch = vec![(
        "broker_read",
        json!({ "root_handle": "workspace", "path": "a.txt" }),
    )];
    let mut coordinator = configured_session(config(), &store, vec![batch])
        .with_epochs(epochs_2)
        .with_tools(reg_2)
        .create_session()
        .await
        .unwrap();
    let results = outcomes(&mut coordinator).await;
    match &results[0] {
        ToolOutcome::Completed { output } => {
            assert_eq!(output, &ToolOutput::text("data-from-project-2"));
        }
        other => panic!("expected Completed reading project-2, got {other:?}"),
    }

    // Revoking context_2 MUST terminate handle_2 (proving it monitors context_2, not context_1).
    assert!(grants.revoke(&identity, &context_2).unwrap());
    wait_for_exit(&handle_2).await;
    assert!(handle_2.stop_reason().is_some());

    // 5. Direct unverified spawns with distinct HostCapProxy instances MUST NOT reuse either.
    let mut unverified_reg_first = ToolRegistry::new();
    let proxy_1: Arc<dyn oms_sdk::HostCapProxy> = Arc::new(DenyAllHostCapProxy::new("proxy-1"));
    let proxy_2: Arc<dyn oms_sdk::HostCapProxy> = Arc::new(DenyAllHostCapProxy::new("proxy-2"));
    let unverified_1 = host
        .spawn_confined_binary(
            Path::new(TOOL_BINARY),
            identity.clone(),
            &domain(),
            proxy_1,
            &mut unverified_reg_first,
        )
        .await
        .unwrap();
    let mut unverified_reg_second = ToolRegistry::new();
    let unverified_2 = host
        .spawn_confined_binary(
            Path::new(TOOL_BINARY),
            identity,
            &domain(),
            proxy_2,
            &mut unverified_reg_second,
        )
        .await
        .unwrap();
    assert_ne!(
        unverified_2.instance_id(),
        unverified_1.instance_id(),
        "must not reuse unverified process across distinct HostCapProxy instances"
    );

    host.shutdown_all().await.unwrap();
}
