//! `oms tui`: the interactive terminal UI.

use std::{
    collections::BTreeSet,
    fs,
    future::pending,
    path::{Path, PathBuf},
    pin::pin,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use oms_admin::git_status::detect_git_status;
use oms_contracts::{
    AuthorizationDomain, BranchId, EngineEvent, ExecutionContextScope, LeaseEpoch,
    ResourceHandleId, RunId, SessionId,
};
use oms_frontend_tui::{
    ComposerShapeId, InteractiveRuntimeUpdate, InteractiveTuiSession, OmsTheme, ThinkingEffort,
    TrustedTuiApprovalChannel, UiChromeConfig,
};
use oms_memory_local::LocalMemorySystem;
use oms_model_catalog::{
    LoadedLiveModelProfile, default_oms_agent_dir, load_default_oms_live_model,
    load_live_model_from_agent_dir,
};
use oms_platform_user::{home_dir, private::create_dir_all};
use oms_runtime::{
    ActiveRunHandle, AutoApproveTrustedChannel, DEFAULT_EVENT_CHANNEL_CAPACITY, RuntimeError,
    SessionCoordinator, SessionCoordinatorConfig, ToolHost, ToolRegistry, WasmComponentConfig,
    readonly_workspace_authority_layers,
};
use oms_sdk::{CancelSignal, SessionStore, TrustedApprovalChannel};
use oms_security_runtime::{
    BrokeredRoot, ConfinedFsCapBroker, LiveEpochFence, LiveEpochs, StreamingLiteralRedactor,
};
use oms_storage_sqlite::SqliteSessionStore;
use oms_store::{HostGrantStore, StoreManager, default_data_dir, project_context_scope};

use crate::{
    CliResult, TuiArgs,
    openai_provider::{
        apply_catalog_overrides, build_any_openai_provider_from_loaded, parse_cli_api_flag,
        provider_capabilities,
    },
    redaction::scrub_text_with_optional_redactor,
    retention_flush::{
        LATE_ANSWER_LIMIT, RETENTION_FLUSH_LIMIT, flush_retention, record_late_answers,
    },
    run::is_inside,
};

/// Directory name of the default data directory of `oms`.
const DATA_DIR_NAME: &str = "oms-v2";

pub(crate) async fn cmd_tui(args: TuiArgs) -> CliResult<()> {
    // 1. Validate visual & API override CLI flags upfront.
    let theme_name = match args.theme.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            OmsTheme::builtin(trimmed)
                .ok_or_else(|| {
                    format!(
                        "unknown --theme `{trimmed}` (expected `dark`, `light`, `alabaster`, or `amethyst`)"
                    )
                })?
                .name
        }
        None => "dark".to_owned(),
    };

    let composer_shape = match args.shape.as_deref() {
        Some(raw) => ComposerShapeId::parse(raw).ok_or_else(|| {
            format!(
                "unknown --shape `{}` (expected `box`, `band`, `claude`, `pi`, `borderless`, `rule`, `field`, or `rail`)",
                raw.trim()
            )
        })?,
        None => ComposerShapeId::Band,
    };

    let api_override = match args.api.as_deref() {
        Some(raw) => parse_cli_api_flag(raw)?,
        None => None,
    };

    if matches!(args.session_id, Some(0)) {
        return Err("--session-id must be >= 1".to_owned());
    }

    let workspace = match args.workspace {
        Some(dir) => dir,
        None => std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
    };
    let explicit_data_dir = args.data_dir.is_some();
    let data_dir = match args.data_dir {
        Some(dir) => dir,
        None => default_data_dir(DATA_DIR_NAME).map_err(|error| error.to_string())?,
    };

    // A new folder must not inherit rules that let other users write to it. An existing one may be
    // a link.
    if !data_dir.is_dir() {
        create_dir_all(&data_dir).map_err(|error| {
            format!(
                "failed to create data directory `{}`: {error}",
                data_dir.display()
            )
        })?;
    }

    // 2. Open durable SQLite stores and compute execution context scope cleanly.
    let session_store = SqliteSessionStore::open(data_dir.join("sessions.sqlite"))
        .map_err(|error| format!("failed to open sessions.sqlite: {error}"))?;
    let memory = Arc::new(
        LocalMemorySystem::open(data_dir.join("memory.sqlite"))
            .map_err(|error| format!("failed to open memory.sqlite: {error}"))?,
    );
    let grant_store = HostGrantStore::open_for_data_dir(&data_dir)
        .map_err(|error| format!("failed to open grants.sqlite: {error}"))?;

    let home = home_dir();
    let ws_canon = fs::canonicalize(&workspace).unwrap_or_else(|_| workspace.clone());
    let running_in_home = home
        .as_deref()
        .is_some_and(|home| fs::canonicalize(home).unwrap_or_else(|_| home.to_owned()) == ws_canon);
    let data_dir_inside_workspace =
        is_inside(&data_dir, &workspace) || grant_store.assert_outside_project(&workspace).is_err();

    let (context_scope, expose_workspace_root) = resolve_tui_workspace_policy(
        &workspace,
        &data_dir,
        explicit_data_dir,
        running_in_home,
        data_dir_inside_workspace,
    )?;

    // 3. Synchronize shared `LiveEpochFence` and confined workspace broker.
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

    let ws_handle = ResourceHandleId::new("workspace")
        .map_err(|error| format!("invalid workspace handle: {error}"))?;
    let fs_broker = Arc::new(ConfinedFsCapBroker::new(epochs.clone()));
    if expose_workspace_root {
        let workspace_root =
            BrokeredRoot::open_default(ws_handle.clone(), &workspace).map_err(|error| {
                format!(
                    "failed to open workspace root `{}`: {error}",
                    workspace.display()
                )
            })?;
        fs_broker.register_root(workspace_root);
    }

    // 4. Resolve target `(session_id, branch_id, should_recover)`.
    let branch_id = BranchId::initial();
    let (session_id, should_recover) = if let Some(explicit_id) = args.session_id {
        let sid = SessionId::new(explicit_id);
        let exists = session_store
            .load_header(sid)
            .await
            .map_err(|error| format!("failed checking session {explicit_id}: {error}"))?
            .is_some();
        (sid, exists)
    } else {
        let mut candidate = 1u64;
        loop {
            let sid = SessionId::new(candidate);
            let exists = session_store
                .load_header(sid)
                .await
                .map_err(|error| format!("failed checking session {candidate}: {error}"))?
                .is_some();
            if !exists {
                break (sid, false);
            }
            candidate = candidate
                .checked_add(1)
                .ok_or_else(|| "exhausted session IDs".to_owned())?;
        }
    };

    // 5. Discover live model profile from `~/.oms/agent/{config.yml,models.yml}` or env fallback.
    let mut offline_reason: Option<String> = None;
    let loaded_live: Option<LoadedLiveModelProfile> = if args.offline {
        offline_reason = Some(
            "Running in --offline mode (slash commands & local UI preview enabled; restart without --offline to send prompts)."
                .to_owned(),
        );
        None
    } else {
        let catalog_res = match &args.oms_agent_dir {
            Some(dir) => {
                load_live_model_from_agent_dir(dir, args.model.as_deref(), Some(epochs.clone()))
            }
            None => match default_oms_agent_dir() {
                Some(dir) => load_live_model_from_agent_dir(
                    &dir,
                    args.model.as_deref(),
                    Some(epochs.clone()),
                ),
                None => load_default_oms_live_model(Some(epochs.clone())),
            },
        };

        match catalog_res {
            Ok(mut loaded) => {
                apply_catalog_overrides(&mut loaded, args.endpoint.as_deref(), api_override)?;
                Some(loaded)
            }
            Err(err) => {
                offline_reason = Some(format!(
                    "No live provider configured ({err}). Configure `~/.oms/agent/models.yml` or set `OPENAI_API_KEY`."
                ));
                None
            }
        }
    };

    // 6. Populate `UiChromeConfig` matching upstream `oh-my-soup` 1:1.
    let (git_branch, git_dirty) = detect_git_status(&workspace).await;
    let (model_label, thinking_effort, context_window_tokens) = match &loaded_live {
        Some(loaded) => (
            loaded.profile.display_name.clone(),
            ThinkingEffort::parse(&loaded.profile.thinking_effort).unwrap_or(ThinkingEffort::High),
            loaded.profile.context_window_tokens,
        ),
        None => (
            "offline (no provider configured)".to_owned(),
            ThinkingEffort::High,
            131_072,
        ),
    };

    let chrome = UiChromeConfig {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        model_label,
        thinking_effort,
        cwd_display: workspace.to_string_lossy().into_owned(),
        home_dir: home.and_then(|dir| dir.into_os_string().into_string().ok()),
        git_branch,
        git_dirty,
        context_window_tokens,
        composer_shape,
        theme_name,
        ..UiChromeConfig::default()
    };

    // 7. Wire R16 physically separated `TrustedTuiApprovalChannel` & live update channels.
    let (approval_channel, approval_driver, _untrusted_ui_handle) =
        TrustedTuiApprovalChannel::new_isolated(32, Duration::from_secs(300));
    let (update_tx, update_rx) = tokio::sync::mpsc::channel::<InteractiveRuntimeUpdate>(1024);
    let (prompt_tx, mut prompt_rx) = tokio::sync::mpsc::channel::<String>(32);
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let (turn_cancel_tx, mut turn_cancel_rx) = tokio::sync::watch::channel(None);

    // 8. Spawn background durable `SessionCoordinator` worker (or non-blocking offline handler).
    let worker_handle = if let Some(loaded) = loaded_live {
        let auth_domain = AuthorizationDomain::new(format!(
            "tui:session:{}:branch:{}",
            session_id.as_u64(),
            branch_id.as_u64()
        ))
        .map_err(|error| format!("invalid authorization domain: {error}"))?;

        let store_mgr = StoreManager::new(data_dir.clone(), grant_store);
        let mut tool_host = ToolHost::new();
        let mut tool_registry = ToolRegistry::new();
        tool_registry.watch_grants(store_mgr.grant_store().clone());

        // Collect explicit `--module` requests plus any authorized active modules from `data_dir`.
        let explicit_set: BTreeSet<String> = args.modules.iter().cloned().collect();
        let mut auto_modules: Vec<String> = Vec::new();
        if let Ok(profile_summary) = store_mgr.show_profile(&context_scope) {
            for active in profile_summary.active_modules {
                let mid = active.identity.module_id.as_str().to_owned();
                if active.grant_check.is_authorized() && !explicit_set.contains(&mid) {
                    auto_modules.push(mid);
                }
            }
        }

        for module_id in explicit_set {
            if let Err(err) = tool_host
                .load_active_from_store_any(
                    &store_mgr,
                    &module_id,
                    &context_scope,
                    policy_epoch,
                    &auth_domain,
                    Arc::clone(&fs_broker),
                    WasmComponentConfig::default(),
                    &mut tool_registry,
                )
                .await
            {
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

        for module_id in auto_modules {
            if let Err(err) = tool_host
                .load_active_from_store_any(
                    &store_mgr,
                    &module_id,
                    &context_scope,
                    policy_epoch,
                    &auth_domain,
                    Arc::clone(&fs_broker),
                    WasmComponentConfig::default(),
                    &mut tool_registry,
                )
                .await
            {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "advisory UI warning; dropped when the UI channel is full or gone"
                )]
                let _ =
                    update_tx.try_send(InteractiveRuntimeUpdate::Engine(EngineEvent::Warning {
                        code: "MODULE_SKIP".to_owned(),
                        message: format!("skipped auto-loading module `{module_id}`: {err}"),
                    }));
            }
        }

        let streamed_chars = Arc::new(AtomicU64::new(0));

        let ws_instructions = if expose_workspace_root {
            format!(
                "You are OMS v2, a formally verified modular Rust coding assistant. Authorized workspace filesystem root_handle is \"{}\"; pass root_handle: \"{}\" when invoking filesystem tools such as read_file or list_dir.",
                ws_handle.as_str(),
                ws_handle.as_str()
            )
        } else {
            "You are OMS v2, a formally verified modular Rust coding assistant. Direct filesystem tool roots are disabled while launched from $HOME to protect local OMS credentials and grant stores; launch `oms` inside a project directory to enable workspace file tools.".to_owned()
        };
        // No thinking callback: it gets unredacted deltas. The UI shows reasoning from
        // `AssistantReasoningDelta` events, which the coordinator redacts across deltas.
        let provider = build_any_openai_provider_from_loaded(
            &loaded,
            epochs.clone(),
            session_store.clone(),
            session_id,
            None,
            Some(ws_instructions.clone()),
        )?;

        let provider_needs =
            provider_capabilities(&loaded.profile.endpoint_url, &loaded.profile.secret_handle)?;

        let engine_id = session_store
            .allocate_engine_id()
            .map_err(|error| format!("failed to allocate an engine ID: {error}"))?;
        let mut coord_cfg = SessionCoordinatorConfig::new(
            engine_id,
            session_id,
            branch_id,
            &loaded.profile.model_id,
        );
        coord_cfg.context_scope = context_scope.clone();
        coord_cfg.authorization_domain = auth_domain;
        coord_cfg.system_instructions = ws_instructions;

        let (coord_event_tx, mut coord_event_rx) =
            tokio::sync::broadcast::channel(DEFAULT_EVENT_CHANNEL_CAPACITY);

        let approval_impl: Arc<dyn TrustedApprovalChannel> = if args.auto_approve {
            Arc::new(AutoApproveTrustedChannel)
        } else {
            Arc::new(approval_channel)
        };

        let builder = SessionCoordinator::builder(coord_cfg, session_store, provider)
            .with_provider_capabilities(provider_needs)
            .with_epochs(epochs)
            .with_local_memory(memory)
            .with_authority_layers(readonly_workspace_authority_layers(&ws_handle))
            .with_tools(tool_registry)
            .with_host_caps(fs_broker)
            .with_redactor(loaded.redactor.clone())
            .with_event_sender(coord_event_tx)
            .with_approval_channel(approval_impl);

        let mut coordinator = if should_recover {
            match builder.recover_session(true).await {
                Ok((coord, _report)) => coord,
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
                Ok(coord) => coord,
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

        let update_tx_events = update_tx.clone();
        let streamed_chars_for_events = Arc::clone(&streamed_chars);
        let event_forwarder = tokio::spawn(async move {
            let mut turn_started_at = Instant::now();
            loop {
                match coord_event_rx.recv().await {
                    Ok(ev) => {
                        match &ev {
                            EngineEvent::TurnStarted { .. } => {
                                streamed_chars_for_events.store(0, Ordering::Relaxed);
                                turn_started_at = Instant::now();
                            }
                            EngineEvent::AssistantTextDelta { delta, .. }
                            | EngineEvent::AssistantReasoningDelta { delta, .. }
                                if !delta.is_empty() =>
                            {
                                let total_chars = streamed_chars_for_events
                                    .fetch_add(delta.len() as u64, Ordering::Relaxed)
                                    .saturating_add(delta.len() as u64);
                                let elapsed = turn_started_at.elapsed().as_secs_f64();
                                if elapsed >= 0.1 {
                                    #[expect(
                                        clippy::cast_precision_loss,
                                        reason = "approximate token rate for display only"
                                    )]
                                    let est_toks = (total_chars as f64) / 4.0;
                                    #[expect(
                                        clippy::let_underscore_must_use,
                                        reason = "live telemetry; dropped when the UI is busy or gone"
                                    )]
                                    let _ = update_tx_events.try_send(
                                        InteractiveRuntimeUpdate::Telemetry {
                                            tok_per_sec: Some(est_toks / elapsed),
                                            context_used_tokens: None,
                                        },
                                    );
                                }
                            }
                            _ => {}
                        }
                        if update_tx_events
                            .send(InteractiveRuntimeUpdate::Engine(ev))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });

        let redactor_for_worker = loaded.redactor;
        let update_tx_worker = update_tx.clone();
        tokio::spawn(async move {
            run_tui_prompts(
                &mut coordinator,
                &mut prompt_rx,
                &mut shutdown_rx,
                &mut turn_cancel_rx,
                &update_tx_worker,
                &streamed_chars,
                &redactor_for_worker,
            )
            .await;
            let evidence_warning =
                record_late_answers(&mut coordinator, Some(&redactor_for_worker)).await;
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort teardown after the TUI has stopped listening"
            )]
            let _ = coordinator.tools().shutdown_confined_tools().await;
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort teardown after the TUI has stopped listening"
            )]
            let _ = tool_host.shutdown_all().await;
            // The terminal UI has ended, so stderr is free.
            let retention_warning = flush_retention(&coordinator, Some(&redactor_for_worker)).await;
            for warning in evidence_warning.iter().chain(&retention_warning) {
                eprintln!("warning: {warning}");
            }
            drop(coordinator);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a forwarder panic only affects display updates during teardown"
            )]
            let _ = event_forwarder.await;
        })
    } else {
        let offline_code = if args.offline {
            "OFFLINE_MODE"
        } else {
            "NO_PROVIDER"
        };
        let notice_msg = offline_reason.unwrap_or_else(|| {
            "No live model provider configured. Configure `~/.oms/agent/models.yml` or set `OPENAI_API_KEY`."
                .to_owned()
        });
        #[expect(
            clippy::let_underscore_must_use,
            reason = "startup UI notice on a fresh channel; display only"
        )]
        let _ = update_tx.try_send(InteractiveRuntimeUpdate::Engine(
            EngineEvent::SessionReady {
                session_id,
                branch_id,
                lease_epoch: LeaseEpoch::initial(),
            },
        ));
        tokio::spawn(async move {
            loop {
                let maybe_prompt = tokio::select! {
                    biased;
                    () = wait_for_shutdown(&mut shutdown_rx) => None,
                    received = prompt_rx.recv() => received,
                };
                let Some(_prompt) = maybe_prompt else {
                    break;
                };
                if update_tx
                    .send(InteractiveRuntimeUpdate::Engine(EngineEvent::Error {
                        code: offline_code.to_owned(),
                        message: notice_msg.clone(),
                    }))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        })
    };

    // 9. Run the 60 FPS interactive `oh-my-soup` graphical terminal session.
    let mut tui_session = InteractiveTuiSession::new(chrome, approval_driver, update_rx, prompt_tx)
        .with_turn_cancel_tx(turn_cancel_tx);
    let run_res = tui_session.run_terminal().await;

    // Closing `tui_session` drops `prompt_tx`. `shutdown_tx` then cancels a running turn, which
    // records its outcome in the journal before the worker stops the tool processes. A worker
    // that takes longer than the limit below is aborted.
    drop(tui_session);
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the worker has already exited if the receiver is gone"
    )]
    let _ = shutdown_tx.send(true);
    let abort_handle = worker_handle.abort_handle();
    let worker_limit = Duration::from_secs(3) + LATE_ANSWER_LIMIT + RETENTION_FLUSH_LIMIT;
    if tokio::time::timeout(worker_limit, worker_handle)
        .await
        .is_err()
    {
        abort_handle.abort();
    }

    run_res.map_err(|error| format!("interactive TUI session error: {error}"))
}

/// Run each prompt from the UI as one turn, until the UI closes or shutdown is signalled.
async fn run_tui_prompts(
    coordinator: &mut SessionCoordinator,
    prompt_rx: &mut tokio::sync::mpsc::Receiver<String>,
    shutdown_rx: &mut tokio::sync::watch::Receiver<bool>,
    turn_cancel_rx: &mut tokio::sync::watch::Receiver<Option<RunId>>,
    update_tx: &tokio::sync::mpsc::Sender<InteractiveRuntimeUpdate>,
    streamed_chars: &AtomicU64,
    redactor: &StreamingLiteralRedactor,
) {
    loop {
        let maybe_prompt = tokio::select! {
            biased;
            () = wait_for_shutdown(shutdown_rx) => None,
            received = prompt_rx.recv() => received,
        };
        let Some(prompt) = maybe_prompt else {
            return;
        };
        let started = Instant::now();
        // Shutdown cancels the turn instead of dropping it. A dropped turn cannot write its
        // outcome to the journal, and the next resume would treat it as a crash.
        let (cancel_tx, cancel_signal) = CancelSignal::channel();
        turn_cancel_rx.mark_unchanged();
        let active_run = coordinator.active_run_tracker();
        let mut turn = pin!(coordinator.run_turn_cancellable(&prompt, cancel_signal));
        let turn_res = tokio::select! {
            biased;
            () = wait_for_shutdown(shutdown_rx) => {
                cancel_tx.send_replace(true);
                turn.await
            }
            () = wait_for_turn_cancel(turn_cancel_rx, &active_run) => {
                cancel_tx.send_replace(true);
                turn.await
            }
            finished = &mut turn => finished,
        };
        match turn_res {
            Ok(summary) => {
                let total_tokens = summary
                    .usage
                    .input_tokens
                    .saturating_add(summary.usage.output_tokens);
                let elapsed = started.elapsed().as_secs_f64().max(0.001);
                let est_from_chars = streamed_chars.load(Ordering::Relaxed).saturating_add(3) / 4;
                let out_tokens = summary.usage.output_tokens.max(est_from_chars);
                #[expect(
                    clippy::cast_precision_loss,
                    reason = "approximate token rate for display only"
                )]
                let tps = (out_tokens > 0).then(|| (out_tokens as f64) / elapsed);
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the receiver is gone only when the TUI is shutting down"
                )]
                let _ = update_tx
                    .send(InteractiveRuntimeUpdate::Telemetry {
                        tok_per_sec: tps,
                        context_used_tokens: (total_tokens > 0).then_some(total_tokens),
                    })
                    .await;
            }
            // The coordinator already reported the end of the turn.
            Err(RuntimeError::Cancelled) => {}
            Err(err) => {
                let msg = scrub_text_with_optional_redactor(Some(redactor), &err.to_string());
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the receiver is gone only when the TUI is shutting down"
                )]
                let _ = update_tx
                    .send(InteractiveRuntimeUpdate::Engine(EngineEvent::Error {
                        code: "TURN_ERROR".to_owned(),
                        message: msg,
                    }))
                    .await;
            }
        }
    }
}

/// Wait until the user cancels the run that is active at that time.
async fn wait_for_turn_cancel(
    cancel_rx: &mut tokio::sync::watch::Receiver<Option<RunId>>,
    active_run: &Mutex<Option<ActiveRunHandle>>,
) {
    while cancel_rx.changed().await.is_ok() {
        let requested = *cancel_rx.borrow_and_update();
        let active = active_run
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|run| run.run_id);
        // A request can arrive after its run ended and the next one started.
        if requested.is_some() && requested == active {
            return;
        }
    }
    pending::<()>().await;
}

async fn wait_for_shutdown(shutdown_rx: &mut tokio::sync::watch::Receiver<bool>) {
    if *shutdown_rx.borrow() {
        return;
    }
    while shutdown_rx.changed().await.is_ok() {
        if *shutdown_rx.borrow() {
            return;
        }
    }
}

fn resolve_tui_workspace_policy(
    workspace: &Path,
    data_dir: &Path,
    explicit_data_dir: bool,
    running_in_home: bool,
    data_dir_inside_workspace: bool,
) -> CliResult<(ExecutionContextScope, bool)> {
    if explicit_data_dir && data_dir_inside_workspace {
        return Err(format!(
            "unsafe --data-dir `{}` resides inside workspace `{}`; choose a data directory outside the workspace",
            data_dir.display(),
            workspace.display()
        ));
    }
    if running_in_home {
        // Bare `oms` launched from $HOME runs cleanly in UserGlobal scope WITHOUT registering
        // `$HOME` as an unrestricted BrokeredRoot (protecting grants.sqlite and ~/.oms/agent/models.yml).
        return Ok((ExecutionContextScope::UserGlobal, false));
    }
    if data_dir_inside_workspace {
        return Err(format!(
            "OMS data directory `{}` resides inside workspace `{}`; pass --data-dir outside the workspace or launch `oms` inside a project directory",
            data_dir.display(),
            workspace.display()
        ));
    }
    Ok((project_context_scope(workspace), true))
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use oms_contracts::{EffectLifecycleState, EngineId, TurnId};

    use super::*;

    #[tokio::test]
    async fn shutdown_during_a_turn_records_the_outcome() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("oms-cli-shutdown-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}/v1", listener.local_addr().unwrap());
        fs::write(
            dir.join("config.yml"),
            "modelRoles:\n  default: local/mock\n",
        )
        .unwrap();
        fs::write(
            dir.join("models.yml"),
            format!(
                "providers:\n  local:\n    baseUrl: \"{base_url}\"\n    api: openai-completions\n    apiKey: \"sk-shutdown-test-key\"\n    models:\n      - id: mock\n        name: Mock\n        contextWindow: 131072\n        maxTokens: 1024\n"
            ),
        )
        .unwrap();

        let session_id = SessionId::new(1);
        let epochs = LiveEpochFence::initial();
        let store = SqliteSessionStore::open(dir.join("sessions.sqlite")).unwrap();
        let loaded = load_live_model_from_agent_dir(&dir, None, Some(epochs.clone())).unwrap();
        let provider = build_any_openai_provider_from_loaded(
            &loaded,
            epochs.clone(),
            store.clone(),
            session_id,
            None,
            None,
        )
        .unwrap();
        let config = |engine_id: u64| {
            SessionCoordinatorConfig::new(
                EngineId::new(engine_id),
                session_id,
                BranchId::initial(),
                "mock",
            )
        };
        let mut coordinator =
            SessionCoordinator::builder(config(1), store.clone(), Arc::clone(&provider))
                .with_epochs(epochs.clone())
                .create_session()
                .await
                .unwrap();

        let (prompt_tx, mut prompt_rx) = tokio::sync::mpsc::channel(1);
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
        let (_turn_cancel_tx, mut turn_cancel_rx) = tokio::sync::watch::channel(None);
        let (update_tx, _update_rx) = tokio::sync::mpsc::channel(8);
        prompt_tx.send("hello".to_owned()).await.unwrap();

        // The server never answers, so the turn is still running when shutdown is signalled.
        let shut_down_on_request = async {
            let (stream, _) = listener.accept().await.unwrap();
            stream.readable().await.unwrap();
            shutdown_tx.send(true).unwrap();
            stream
        };
        let streamed_chars = AtomicU64::new(0);
        let worker = run_tui_prompts(
            &mut coordinator,
            &mut prompt_rx,
            &mut shutdown_rx,
            &mut turn_cancel_rx,
            &update_tx,
            &streamed_chars,
            &loaded.redactor,
        );
        tokio::time::timeout(
            Duration::from_secs(30),
            Box::pin(async { tokio::join!(shut_down_on_request, worker) }),
        )
        .await
        .expect("the worker must stop after shutdown");
        drop(coordinator);

        let journal = store.load_journal(session_id).await.unwrap();
        assert!(
            journal
                .iter()
                .any(|entry| entry.state == EffectLifecycleState::OutcomeUnknown),
            "the cancelled turn must write its outcome: {journal:?}"
        );
        let (_recovered, report) = SessionCoordinator::builder(config(2), store, provider)
            .with_epochs(epochs)
            .recover_session(true)
            .await
            .unwrap();
        assert!(
            report.recovered_effects.is_empty(),
            "resume must not treat a clean exit as a crash: {report:?}"
        );

        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of the test directory"
        )]
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn only_a_request_for_the_active_run_cancels_it() {
        let (cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(None);
        let active_run = Mutex::new(Some(ActiveRunHandle {
            run_id: RunId::new(2),
            turn_id: TurnId::new(5),
        }));
        cancel_tx.send(Some(RunId::new(1))).unwrap();
        let stale = tokio::time::timeout(
            Duration::from_millis(20),
            wait_for_turn_cancel(&mut cancel_rx, &active_run),
        );
        assert!(stale.await.is_err(), "run 1 has already ended");

        cancel_tx.send(Some(RunId::new(2))).unwrap();
        tokio::time::timeout(
            Duration::from_secs(5),
            wait_for_turn_cancel(&mut cancel_rx, &active_run),
        )
        .await
        .unwrap();
    }

    #[test]
    fn t1_h4_tui_workspace_policy_protects_home_and_rejects_data_dir_inside_workspace() {
        let ws = Path::new("/tmp/proj");
        let data_inside = Path::new("/tmp/proj/data");
        let data_outside = Path::new("/tmp/oms-data");

        // Explicit --data-dir inside workspace MUST fail closed even in $HOME.
        assert!(resolve_tui_workspace_policy(ws, data_inside, true, false, true).is_err());
        assert!(resolve_tui_workspace_policy(ws, data_inside, true, true, true).is_err());

        // Non-home workspace containing default data_dir MUST fail closed (no silent UserGlobal widening).
        assert!(resolve_tui_workspace_policy(ws, data_inside, false, false, true).is_err());

        // Bare `oms` launched from $HOME with default data_dir launches cleanly with expose_workspace_root = false!
        let (home_scope, expose_home) =
            resolve_tui_workspace_policy(ws, data_inside, false, true, true)
                .expect("bare oms in $HOME must launch cleanly");
        assert_eq!(home_scope, ExecutionContextScope::UserGlobal);
        assert!(
            !expose_home,
            "$HOME must NEVER be registered as an unrestricted BrokeredRoot"
        );

        // Normal project workspace with external data_dir gets project scope + BrokeredRoot!
        let (proj_scope, expose_proj) =
            resolve_tui_workspace_policy(ws, data_outside, false, false, false)
                .expect("normal project workspace must succeed");
        assert!(matches!(proj_scope, ExecutionContextScope::Project { .. }));
        assert!(expose_proj);
    }
}
