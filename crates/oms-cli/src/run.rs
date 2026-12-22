//! `oms run`: one durable turn without the terminal UI.

use std::{
    fs,
    io::Write,
    path::Path,
    pin::pin,
    sync::{Arc, Mutex},
};

use oms_admin::{
    context_scope::parse_context_scope,
    json_output::print_json,
    terminal_text::{TerminalTextFilter, clean_terminal_text, escape_json_controls},
};
use oms_contracts::{
    AuthorizationDomain, BranchId, CapabilitySpec, CredentialScope, EngineEvent, LeaseEpoch,
    ProviderAccountAffinity, RedirectPolicy, ResourceHandleId, SecretHandleId, SessionId,
};
use oms_memory_local::LocalMemorySystem;
use oms_model_catalog::{
    default_oms_agent_dir, load_default_oms_live_model, load_live_model_from_agent_dir,
};
use oms_platform_user::{home_dir, private::create_dir_all};
use oms_provider_openai::{
    AnyOpenAiProvider, ChatCompletionsCompat, DEFAULT_OPENAI_RESPONSES_ENDPOINT, OpenAiApiKind,
    OpenAiChatCompletionsConfig, OpenAiChatCompletionsProvider, OpenAiResponsesConfig,
    OpenAiResponsesProvider, PROVIDER_MODULE_ID, ThinkingCallback,
    resolve_chat_completions_endpoint,
};
use oms_runtime::{
    AutoApproveTrustedChannel, DenyAllApprovalChannel, RuntimeError, SessionCoordinator,
    SessionCoordinatorConfig, SqliteContributionResolver, SqliteReplayPayloadStore, ToolHost,
    ToolRegistry, TurnSummary, WasmComponentConfig, readonly_workspace_authority_layers,
};
use oms_sdk::{
    CancelSignal, ContributionResolver, EpochProvider, Provider, SdkError, SessionStore,
};
use oms_security_runtime::{
    BrokerSecretEntry, BrokeredRoot, ConfinedFsCapBroker, LiveEpochFence, LiveEpochs,
    ScopedHttpCredentialBroker, StreamingLiteralRedactor, account_tag, canonical_origin,
};
use oms_storage_sqlite::SqliteSessionStore;
use oms_store::{HostGrantStore, StoreManager, execution_context_key, project_context_scope};
use serde::Serialize;
use url::Url;

use crate::{
    CliResult, RunArgs,
    interrupt::wait_for_interrupt,
    openai_provider::{
        apply_catalog_overrides, build_any_openai_provider_from_loaded, parse_cli_api_flag,
        provider_capabilities,
    },
    redaction::{build_cli_api_key_redactor, scrub_text_with_optional_redactor},
    retention_flush::{flush_retention, record_late_answers},
};

#[derive(Debug, Serialize)]
struct RunSummaryOutput {
    session_id: u64,
    branch_id: u64,
    run_id: u64,
    turn_id: u64,
    resumed: bool,
    context_key: String,
    steps_executed: usize,
    final_text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    thinking_summary: Option<String>,
    finish_reason: String,
    tool_results_count: usize,
    frozen_receipts_count: usize,
    replayed_receipt_ids: Vec<String>,
    recovered_effects_count: usize,
    loaded_modules: Vec<String>,
}

/// Whether `path` is `dir` or below it, with symlinks resolved.
pub(crate) fn is_inside(path: &Path, dir: &Path) -> bool {
    let real_path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let real_dir = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    real_path.starts_with(real_dir)
}

/// Refuse a workspace that would let tools read the home directory, which holds provider keys.
fn reject_workspace_with_home(workspace: &Path, home: Option<&Path>) -> CliResult<()> {
    let Some(home) = home else {
        return Ok(());
    };
    let workspace_canon = fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    let home_canon = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    if home_canon.starts_with(&workspace_canon) {
        return Err(format!(
            "--workspace `{}` is or contains the home directory `{}`, so tools could read OMS credentials; choose a project directory",
            workspace.display(),
            home.display()
        ));
    }
    Ok(())
}

pub(crate) async fn cmd_run(args: RunArgs, json_output: bool) -> CliResult<()> {
    reject_workspace_with_home(&args.workspace, home_dir().as_deref())?;

    // A new folder must not inherit rules that let other users write to it. An existing one may be
    // a link.
    if !args.data_dir.is_dir() {
        create_dir_all(&args.data_dir).map_err(|error| {
            format!(
                "failed to create --data-dir `{}`: {error}",
                args.data_dir.display()
            )
        })?;
    }

    let (context_scope, project_path) = match &args.context {
        Some(raw) => parse_context_scope(raw)?,
        None => (
            project_context_scope(&args.workspace),
            Some(args.workspace.clone()),
        ),
    };

    // 1. Open host stores (`sessions.sqlite`, `memory.sqlite`, `grants.sqlite`).
    let session_store = SqliteSessionStore::open(args.data_dir.join("sessions.sqlite"))
        .map_err(|error| format!("failed to open sessions.sqlite: {error}"))?;
    let memory = Arc::new(
        LocalMemorySystem::open(args.data_dir.join("memory.sqlite"))
            .map_err(|error| format!("failed to open memory.sqlite: {error}"))?,
    );
    let grant_store = HostGrantStore::open_for_data_dir(&args.data_dir)
        .map_err(|error| format!("failed to open grants.sqlite: {error}"))?;

    // The grant store of the default data directory is in a shared directory next to it, so check
    // both locations.
    for project in [Some(&args.workspace), project_path.as_ref()]
        .into_iter()
        .flatten()
    {
        if is_inside(&args.data_dir, project) {
            return Err(format!(
                "unsafe --data-dir `{}` is inside `{}`",
                args.data_dir.display(),
                project.display()
            ));
        }
        grant_store
            .assert_outside_project(project)
            .map_err(|error| format!("unsafe grant store location: {error}"))?;
    }

    // 2. Seed optional `--memory-note KEY=VAL` entries for `context_scope`.
    for raw_note in &args.memory_notes {
        let Some((key, val)) = raw_note.split_once('=') else {
            return Err(format!(
                "invalid --memory-note `{raw_note}` (expected `KEY=VALUE`)"
            ));
        };
        let key = key.trim();
        if key.is_empty() {
            return Err(format!("invalid --memory-note `{raw_note}` (empty key)"));
        }
        match memory.add_note(&context_scope, key, val) {
            Ok(_) => {}
            Err(SdkError::FenceConflict(_)) => {
                memory
                    .update_note(&context_scope, key, val)
                    .map_err(|error| format!("failed to update memory note `{key}`: {error}"))?;
            }
            Err(err) => return Err(format!("failed to add memory note `{key}`: {err}")),
        }
    }

    // 3. Determine target `SessionId` and `BranchId`.
    let branch_id = BranchId::initial();
    let session_id = match (args.session_id, args.resume) {
        (Some(0), _) => return Err("--session-id must be >= 1".to_owned()),
        (Some(id), _) => SessionId::new(id),
        (None, true) => {
            return Err("--session-id is required when using --resume".to_owned());
        }
        (None, false) => {
            let mut candidate = 1u64;
            loop {
                let sid = SessionId::new(candidate);
                let exists = session_store
                    .load_header(sid)
                    .await
                    .map_err(|error| format!("failed checking session {candidate}: {error}"))?
                    .is_some();
                if !exists {
                    break sid;
                }
                candidate = candidate
                    .checked_add(1)
                    .ok_or_else(|| "exhausted session IDs".to_owned())?;
            }
        }
    };

    // 4. Construct shared `LiveEpochFence` synchronized with `HostGrantStore`.
    let policy_epoch = grant_store
        .current_policy_epoch()
        .map_err(|error| format!("failed to read policy_epoch: {error}"))?;
    let capability_epoch = grant_store
        .current_capability_epoch()
        .map_err(|error| format!("failed to read capability_epoch: {error}"))?;
    let epochs = LiveEpochFence::new(LiveEpochs::new(
        LeaseEpoch::initial(),
        policy_epoch,
        capability_epoch,
    ));

    // 5. Configure `ConfinedFsCapBroker` with a single `BrokeredRoot` ("workspace").
    let ws_handle = ResourceHandleId::new("workspace")
        .map_err(|error| format!("invalid workspace handle: {error}"))?;
    let fs_broker = Arc::new(ConfinedFsCapBroker::new(epochs.clone()));
    let workspace_root =
        BrokeredRoot::open_default(ws_handle.clone(), &args.workspace).map_err(|error| {
            format!(
                "failed to open confined workspace root `{}`: {error}",
                args.workspace.display()
            )
        })?;
    fs_broker.register_root(workspace_root);

    // 6. Configure `ScopedHttpCredentialBroker` + `StreamingLiteralRedactor` + `AnyOpenAiProvider`.
    let api_flag_override = parse_cli_api_flag(&args.api)?;
    // Holds unredacted text: a secret can be split across deltas, so only the joined text can be
    // redacted. Do not print it before that.
    let thinking_buf: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let thinking_acc = Arc::clone(&thinking_buf);
    let thinking_cb: ThinkingCallback = Arc::new(move |delta: &str| {
        if let Ok(mut guard) = thinking_acc.lock() {
            guard.push_str(delta);
        }
    });

    let (provider, provider_needs, effective_model, redactor): (
        Arc<dyn Provider>,
        Vec<CapabilitySpec>,
        String,
        Option<StreamingLiteralRedactor>,
    ) = if args.oms_catalog {
        let mut loaded = match &args.oms_agent_dir {
            Some(dir) => {
                load_live_model_from_agent_dir(dir, args.model.as_deref(), Some(epochs.clone()))
            }
            None => {
                if let Some(dir) = default_oms_agent_dir() {
                    load_live_model_from_agent_dir(
                        &dir,
                        args.model.as_deref(),
                        Some(epochs.clone()),
                    )
                } else {
                    load_default_oms_live_model(Some(epochs.clone()))
                }
            }
        }
        .map_err(|error| {
            format!("failed to load brokered live model from `~/.oms/agent`: {error}")
        })?;

        apply_catalog_overrides(&mut loaded, args.endpoint.as_deref(), api_flag_override)?;

        let ws_instructions = format!(
            "You are OMS v2, a formally verified modular Rust coding assistant. Authorized workspace filesystem root_handle is \"{}\"; pass root_handle: \"{}\" when invoking filesystem tools such as read_file or list_dir.",
            ws_handle.as_str(),
            ws_handle.as_str()
        );
        let prov = build_any_openai_provider_from_loaded(
            &loaded,
            epochs.clone(),
            session_store.clone(),
            session_id,
            Some(thinking_cb),
            Some(ws_instructions),
        )?;
        let needs =
            provider_capabilities(&loaded.profile.endpoint_url, &loaded.profile.secret_handle)?;
        (prov, needs, loaded.profile.model_id, Some(loaded.redactor))
    } else {
        let raw_endpoint = args
            .endpoint
            .as_deref()
            .unwrap_or(DEFAULT_OPENAI_RESPONSES_ENDPOINT)
            .trim();
        let model_name = args
            .model
            .as_deref()
            .unwrap_or("gpt-5-codex")
            .trim()
            .to_owned();

        let api_kind = match api_flag_override {
            Some(explicit) => explicit,
            None => {
                if raw_endpoint
                    .trim_end_matches('/')
                    .ends_with("/chat/completions")
                {
                    OpenAiApiKind::ChatCompletions
                } else {
                    OpenAiApiKind::Responses
                }
            }
        };

        let resolved_endpoint = match api_kind {
            OpenAiApiKind::Responses => raw_endpoint.to_owned(),
            OpenAiApiKind::ChatCompletions => resolve_chat_completions_endpoint(raw_endpoint),
        };

        let parsed_endpoint = Url::parse(&resolved_endpoint)
            .map_err(|error| format!("invalid --endpoint URL `{resolved_endpoint}`: {error}"))?;
        let endpoint_origin = canonical_origin(&parsed_endpoint)
            .map_err(|error| format!("invalid --endpoint origin: {error}"))?;
        let allowed_paths = if parsed_endpoint.path().starts_with('/') {
            vec![parsed_endpoint.path().to_owned()]
        } else {
            Vec::new()
        };

        let api_key = std::env::var(&args.api_key_env).map_err(|_| {
            format!(
                "API key environment variable `{}` is not set",
                args.api_key_env
            )
        })?;
        if api_key.trim().is_empty() {
            return Err(format!(
                "API key environment variable `{}` must not be empty",
                args.api_key_env
            ));
        }

        let secret_handle = SecretHandleId::new("openai-api-key")
            .map_err(|error| format!("invalid secret handle: {error}"))?;

        let needs = provider_capabilities(&resolved_endpoint, &secret_handle)?;
        // Another key is another account, whose signed provider state must not be mixed in.
        let affinity = ProviderAccountAffinity::new(format!("oms-cli-{}", account_tag(&api_key)))
            .map_err(|error| format!("invalid account affinity: {error}"))?;

        let active_redactor = build_cli_api_key_redactor(&api_key)?;
        let redactor = Some(active_redactor.clone());

        let http_broker = ScopedHttpCredentialBroker::new(epochs.clone())
            .map_err(|error| format!("failed to construct HTTP credential broker: {error}"))?
            .with_redactor(active_redactor.clone());
        http_broker
            .register_secret(
                BrokerSecretEntry::new(
                    secret_handle.clone(),
                    api_key,
                    vec![endpoint_origin],
                    allowed_paths,
                )
                .map_err(|error| {
                    format!("failed to register provider secret on HTTP broker: {error}")
                })?
                .with_allowed_methods(["POST"])
                .with_credential_scope(CredentialScope {
                    provider_instance: PROVIDER_MODULE_ID.to_owned(),
                    account: affinity.clone(),
                }),
            )
            .map_err(|error| format!("failed to register secret entry: {error}"))?;
        let http_broker = Arc::new(http_broker);

        let epoch_provider: Arc<dyn EpochProvider> = Arc::new(epochs.clone());
        let contrib_resolver: Arc<dyn ContributionResolver> = Arc::new(
            SqliteContributionResolver::new(session_store.clone(), session_id, redactor.clone()),
        );
        let replay_store = Arc::new(
            SqliteReplayPayloadStore::new(session_store.clone(), session_id)
                .with_redactor(active_redactor),
        );

        let any_provider = match api_kind {
            OpenAiApiKind::Responses => {
                let provider_cfg = OpenAiResponsesConfig::new(
                    resolved_endpoint,
                    model_name.clone(),
                    affinity,
                    secret_handle,
                )
                .with_redirect_policy(RedirectPolicy::DenyAll);
                let responses_provider =
                    OpenAiResponsesProvider::new(provider_cfg, Arc::clone(&http_broker) as _)
                        .map_err(|error| {
                            format!("failed to construct OpenAiResponsesProvider: {error}")
                        })?
                        .with_epoch_provider(epoch_provider)
                        .with_contribution_resolver(contrib_resolver)
                        .with_replay_store(replay_store);
                AnyOpenAiProvider::Responses(responses_provider)
            }
            OpenAiApiKind::ChatCompletions => {
                let provider_cfg = OpenAiChatCompletionsConfig::new(
                    resolved_endpoint,
                    model_name.clone(),
                    affinity,
                    secret_handle,
                )
                .with_compat(ChatCompletionsCompat::default())
                .with_redirect_policy(RedirectPolicy::DenyAll);
                let chat_provider =
                    OpenAiChatCompletionsProvider::new(provider_cfg, Arc::clone(&http_broker) as _)
                        .map_err(|error| {
                            format!("failed to construct OpenAiChatCompletionsProvider: {error}")
                        })?
                        .with_epoch_provider(epoch_provider)
                        .with_contribution_resolver(contrib_resolver)
                        .with_replay_store(replay_store)
                        .with_thinking_callback(thinking_cb);
                AnyOpenAiProvider::ChatCompletions(chat_provider)
            }
        };
        (
            any_provider.into_arc_provider(),
            needs,
            model_name,
            redactor,
        )
    };

    // 7. Load any requested verified confined modules under real OS confinement (`ToolHost`).
    let auth_domain = AuthorizationDomain::new(format!(
        "cli:session:{}:branch:{}",
        session_id.as_u64(),
        branch_id.as_u64()
    ))
    .map_err(|error| format!("invalid authorization domain: {error}"))?;

    let store_mgr = StoreManager::new(args.data_dir.clone(), grant_store);
    let mut tool_host = ToolHost::new();
    let mut tool_registry = ToolRegistry::new();
    tool_registry.watch_grants(store_mgr.grant_store().clone());
    let mut loaded_modules = Vec::new();

    for module_id in &args.modules {
        match tool_host
            .load_active_from_store_any(
                &store_mgr,
                module_id,
                &context_scope,
                policy_epoch,
                &auth_domain,
                Arc::clone(&fs_broker),
                WasmComponentConfig::default(),
                &mut tool_registry,
            )
            .await
        {
            Ok(_handle) => loaded_modules.push(module_id.clone()),
            Err(err) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort teardown; the original error is returned"
                )]
                let _ = tool_host.shutdown_all().await;
                return Err(format!(
                    "failed to load verified confined module `{module_id}`: {err}"
                ));
            }
        }
    }

    // 8. Build or recover `SessionCoordinator`.
    let engine_id = session_store
        .allocate_engine_id()
        .map_err(|error| format!("failed to allocate an engine ID: {error}"))?;
    let mut coord_cfg =
        SessionCoordinatorConfig::new(engine_id, session_id, branch_id, &effective_model);
    coord_cfg.context_scope = context_scope.clone();
    coord_cfg.authorization_domain = auth_domain;
    coord_cfg.system_instructions = format!(
        "You are OMS v2, a formally verified modular Rust coding assistant. Authorized workspace filesystem root_handle is \"{}\"; pass root_handle: \"{}\" when invoking filesystem tools such as read_file or list_dir.",
        ws_handle.as_str(),
        ws_handle.as_str()
    );

    let output_redactor = redactor.clone();
    let mut builder = SessionCoordinator::builder(coord_cfg, session_store, provider)
        .with_provider_capabilities(provider_needs)
        .with_epochs(epochs)
        .with_local_memory(memory)
        .with_authority_layers(readonly_workspace_authority_layers(&ws_handle))
        .with_tools(tool_registry)
        .with_host_caps(fs_broker);

    if let Some(active_redactor) = redactor {
        builder = builder.with_redactor(active_redactor);
    }
    if args.auto_approve {
        builder = builder.with_approval_channel(Arc::new(AutoApproveTrustedChannel));
    } else {
        builder = builder.with_approval_channel(Arc::new(DenyAllApprovalChannel::default()));
    }

    let (mut coordinator, recovered_effects_count) = if args.resume {
        match builder.recover_session(true).await {
            Ok((coord, report)) => (coord, report.recovered_effects.len()),
            Err(err) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort teardown; the original error is returned"
                )]
                let _ = tool_host.shutdown_all().await;
                return Err(format!(
                    "failed to recover session {}: {err}",
                    session_id.as_u64()
                ));
            }
        }
    } else {
        match builder.create_session().await {
            Ok(coord) => (coord, 0usize),
            Err(err) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort teardown; the original error is returned"
                )]
                let _ = tool_host.shutdown_all().await;
                return Err(format!(
                    "failed to create session {}: {err}",
                    session_id.as_u64()
                ));
            }
        }
    };

    // 9. Subscribe to `EngineEvent` stream and print streaming updates cleanly.
    let mut event_rx = coordinator.subscribe_events();
    let stream_human_stdout = !json_output;
    let event_task = tokio::spawn(async move {
        let mut saw_text_delta = false;
        let mut text_filter = TerminalTextFilter::default();
        let mut reasoning_filter = TerminalTextFilter::default();
        loop {
            match event_rx.recv().await {
                Ok(EngineEvent::AssistantTextDelta { delta, .. }) => {
                    if stream_human_stdout && !delta.is_empty() {
                        print!("{}", text_filter.push(&delta));
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort flush of streamed progress output"
                        )]
                        let _ = std::io::stdout().flush();
                        saw_text_delta = true;
                    }
                }
                Ok(EngineEvent::AssistantReasoningDelta { delta, .. }) => {
                    if stream_human_stdout && !delta.is_empty() {
                        eprint!("{}", reasoning_filter.push(&delta));
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort flush of streamed progress output"
                        )]
                        let _ = std::io::stderr().flush();
                    }
                }
                Ok(EngineEvent::ToolCallStatus {
                    logical_call_id,
                    tool_name,
                    state,
                    ..
                }) => {
                    // The message before a tool call is complete.
                    print!("{}", text_filter.finish());
                    eprint!("{}", reasoning_filter.finish());
                    if stream_human_stdout {
                        eprintln!(
                            "[tool #{}: {} -> {:?}]",
                            logical_call_id.as_u64(),
                            clean_terminal_text(&tool_name),
                            state
                        );
                    }
                }
                Ok(EngineEvent::ToolProgress(upd)) => {
                    if stream_human_stdout {
                        eprintln!(
                            "[tool #{} progress] {}",
                            upd.logical_call_id.as_u64(),
                            clean_terminal_text(&upd.message)
                        );
                    }
                }
                Ok(EngineEvent::ToolCallFinished { result, .. }) => {
                    if stream_human_stdout {
                        eprintln!(
                            "[tool #{} ({}) finished]",
                            result.logical_call_id.as_u64(),
                            clean_terminal_text(&result.tool_name)
                        );
                    }
                }
                Ok(EngineEvent::TurnFailed { code, message, .. }) => {
                    print!("{}", text_filter.finish());
                    eprint!("{}", reasoning_filter.finish());
                    eprintln!(
                        "[turn_failed:{}] {}",
                        clean_terminal_text(&code),
                        clean_terminal_text(&message)
                    );
                }
                Ok(EngineEvent::Warning { code, message }) => {
                    eprintln!(
                        "[warning:{}] {}",
                        clean_terminal_text(&code),
                        clean_terminal_text(&message)
                    );
                }
                Ok(EngineEvent::Error { code, message }) => {
                    eprintln!(
                        "[error:{}] {}",
                        clean_terminal_text(&code),
                        clean_terminal_text(&message)
                    );
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
        print!("{}", text_filter.finish());
        eprint!("{}", reasoning_filter.finish());
        if stream_human_stdout && saw_text_delta {
            println!();
        }
    });

    // 10. Execute turn & ALWAYS shut down confined tool processes cleanly.
    let turn_res = run_turn_until_interrupted(&mut coordinator, &args.prompt).await;
    let evidence_warning = record_late_answers(&mut coordinator, output_redactor.as_ref()).await;
    let shutdown_tools_res = coordinator.tools().shutdown_confined_tools().await;
    let shutdown_host_res = tool_host.shutdown_all().await;
    let retention_warning = flush_retention(&coordinator, output_redactor.as_ref()).await;
    drop(coordinator);
    #[expect(
        clippy::let_underscore_must_use,
        reason = "a printer task panic is already reported; the turn result takes priority"
    )]
    let _ = event_task.await;
    if stream_human_stdout {
        for warning in evidence_warning.iter().chain(&retention_warning) {
            eprintln!("warning: {warning}");
        }
    }

    let summary = turn_res.map_err(|error| {
        let raw_msg = format!("turn execution failed: {error}");
        clean_terminal_text(&scrub_text_with_optional_redactor(
            output_redactor.as_ref(),
            &raw_msg,
        ))
    })?;
    if let Err(err) = shutdown_tools_res {
        return Err(format!("failed shutting down confined tools: {err}"));
    }
    if let Err(err) = shutdown_host_res {
        return Err(format!("failed shutting down tool host: {err}"));
    }

    let thinking_summary = thinking_buf
        .lock()
        .ok()
        .map(|text| {
            scrub_text_with_optional_redactor(output_redactor.as_ref(), &text)
                .trim()
                .to_owned()
        })
        .filter(|text| !text.is_empty());

    let out = RunSummaryOutput {
        session_id: session_id.as_u64(),
        branch_id: branch_id.as_u64(),
        run_id: summary.run_id.as_u64(),
        turn_id: summary.turn_id.as_u64(),
        resumed: args.resume,
        context_key: execution_context_key(&context_scope),
        steps_executed: summary.steps_executed,
        final_text: summary.final_text,
        thinking_summary,
        finish_reason: format!("{:?}", summary.finish_reason),
        tool_results_count: summary.tool_results.len(),
        frozen_receipts_count: summary.frozen_receipts.len(),
        replayed_receipt_ids: summary.replayed_receipt_ids,
        recovered_effects_count,
        loaded_modules,
    };

    if json_output {
        print_json(&out)?;
    } else {
        if let Some(ref thought) = out.thinking_summary {
            eprintln!("[thinking] {}", clean_terminal_text(thought));
        }
        let summary_json = serde_json::to_string(&out)
            .map_err(|error| format!("failed to serialize summary JSON: {error}"))?;
        eprintln!("{}", escape_json_controls(&summary_json));
    }

    Ok(())
}

/// Run one turn. Ctrl-C or SIGTERM cancels it, so that it still records its outcome in the journal
/// and the tool processes are stopped. A second signal stops waiting for that.
async fn run_turn_until_interrupted(
    coordinator: &mut SessionCoordinator,
    prompt: &str,
) -> Result<TurnSummary, RuntimeError> {
    let (cancel_tx, cancel_signal) = CancelSignal::channel();
    let mut turn = pin!(coordinator.run_turn_cancellable(prompt, cancel_signal));
    tokio::select! {
        biased;
        finished = &mut turn => finished,
        () = wait_for_interrupt() => {
            cancel_tx.send_replace(true);
            tokio::select! {
                biased;
                finished = &mut turn => finished,
                () = wait_for_interrupt() => Err(RuntimeError::Cancelled),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use oms_frontend_tui::sanitize_terminal_text;

    use super::*;

    #[test]
    fn complete_sequences_are_removed_like_in_the_tui() {
        for text in [
            "plain\n\ttext é",
            "a\x1b]52;c;eA==\x07b",
            "a\x1b]8;;http://x\x1b\\b",
            "a\x1b[31mb\x1b[0m",
            "a\x1bPq\x07\x1b\\b",
            "a\x1bcb",
            "a\x1b\nb",
            "a\x07\x08\rb\x7f",
            "a\u{202E}b",
        ] {
            assert_eq!(
                clean_terminal_text(text),
                sanitize_terminal_text(text),
                "{text:?}"
            );
        }
    }

    #[test]
    fn run_workspace_may_be_inside_home_but_not_contain_it() {
        let home = Path::new("/nonexistent/home/user");
        assert!(reject_workspace_with_home(home, Some(home)).is_err());
        assert!(reject_workspace_with_home(Path::new("/nonexistent/home"), Some(home)).is_err());
        assert!(reject_workspace_with_home(&home.join("project"), Some(home)).is_ok());
        assert!(
            reject_workspace_with_home(Path::new("/nonexistent/home/user2"), Some(home)).is_ok()
        );
        assert!(reject_workspace_with_home(home, None).is_ok());
    }
}
