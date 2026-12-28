//! `oms tui`: the interactive terminal UI.

use std::{
    collections::BTreeSet,
    fs,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use oms_admin::git_status::detect_git_status;
use oms_contracts::{
    AuthorizationDomain, BranchId, EngineEvent, LeaseEpoch, ResourceHandleId, SessionId,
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
    AutoApproveTrustedChannel, DEFAULT_EVENT_CHANNEL_CAPACITY, SessionCoordinator,
    SessionCoordinatorConfig, ToolHost, ToolRegistry, WasmComponentConfig,
    readonly_workspace_authority_layers,
};
use oms_sdk::{SessionStore, TrustedApprovalChannel};
use oms_security_runtime::{BrokeredRoot, ConfinedFsCapBroker, LiveEpochFence, LiveEpochs};
use oms_storage_sqlite::SqliteSessionStore;
use oms_store::{HostGrantStore, StoreManager, default_data_dir};
use tokio::sync::mpsc::Sender;

use crate::{
    CliResult,
    cli_args::TuiArgs,
    daemon_socket::resolve_daemon_socket,
    interrupt::wait_for_interrupt_unless_editor_active,
    openai_provider::{
        apply_catalog_overrides, build_any_openai_provider_from_loaded, parse_cli_api_flag,
        provider_capabilities,
    },
    prompt_worker::{run_tui_prompts, wait_for_shutdown},
    retention_flush::{
        LATE_ANSWER_LIMIT, RETENTION_FLUSH_LIMIT, flush_retention, record_late_answers,
    },
    session_choice::next_unused_session_id,
    workspace_policy::{
        is_inside, reject_workspace_with_home, resolve_tui_workspace_policy, workspace_instructions,
    },
};

/// Longest wait for the worker after the UI has ended: for the running turn, the late answers of
/// tools and the memory backend.
const WORKER_EXIT_LIMIT: Duration = Duration::from_secs(3)
    .saturating_add(LATE_ANSWER_LIMIT)
    .saturating_add(RETENTION_FLUSH_LIMIT);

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
    let home = home_dir();
    let ws_canon = fs::canonicalize(&workspace).unwrap_or_else(|_| workspace.clone());
    let running_in_home = home
        .as_deref()
        .is_some_and(|home| fs::canonicalize(home).unwrap_or_else(|_| home.to_owned()) == ws_canon);
    // The home directory itself is opened without file tools. A directory around it cannot be.
    if !running_in_home {
        reject_workspace_with_home(&workspace, home.as_deref())?;
    }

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
        (next_unused_session_id(&session_store).await?, false)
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
        match store_mgr.show_profile(&context_scope) {
            Ok(profile_summary) => {
                for active in profile_summary.active_modules {
                    let mid = active.identity.module_id.as_str().to_owned();
                    if active.grant_check.is_authorized() && !explicit_set.contains(&mid) {
                        auto_modules.push(mid);
                    }
                }
            }
            Err(err) => {
                warn_about_modules(&update_tx, format!("no installed module was loaded: {err}"));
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
                warn_about_modules(
                    &update_tx,
                    format!("skipped auto-loading module `{module_id}`: {err}"),
                );
            }
        }

        let streamed_chars = Arc::new(AtomicU64::new(0));

        let ws_instructions = if expose_workspace_root {
            workspace_instructions(&ws_handle)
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
        )?
        .into_arc_provider();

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

        let mut builder = SessionCoordinator::builder(coord_cfg, session_store, provider)
            .with_provider_capabilities(provider_needs)
            .with_epochs(epochs)
            .with_local_memory(memory)
            .with_authority_layers(readonly_workspace_authority_layers(&ws_handle))
            .with_tools(tool_registry)
            .with_host_caps(fs_broker)
            .with_redactor(loaded.redactor.clone())
            .with_event_sender(coord_event_tx)
            .with_approval_channel(approval_impl);
        if let Some(sock) = resolve_daemon_socket(args.daemon_socket.as_deref()).await {
            builder = builder
                .with_daemon_socket(sock)
                .with_daemon_lease_data_dir(&data_dir);
        }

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
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        let warning = EngineEvent::Warning {
                            code: "EVENTS_LOST".to_owned(),
                            message: format!(
                                "{skipped} updates were lost, so the text above can have gaps"
                            ),
                        };
                        if update_tx_events
                            .send(InteractiveRuntimeUpdate::Engine(warning))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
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
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort daemon lease release during TUI teardown"
            )]
            let _ = coordinator.release_daemon_lease().await;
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
    let editor_active = tui_session.external_editor_active_flag();
    // Ctrl-C is a key press here, so a signal comes from another process, from a foreground
    // external `$EDITOR` child (`editor_active == true`), or from the end of the terminal.
    // Dropping `run_terminal` restores the terminal.
    let run_res = tokio::select! {
        biased;
        () = wait_for_interrupt_unless_editor_active(editor_active) => Err("interrupted".to_owned()),
        ended = tui_session.run_terminal() => {
            ended.map_err(|error| format!("interactive TUI session error: {error}"))
        }
    };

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
    if tokio::time::timeout(WORKER_EXIT_LIMIT, worker_handle)
        .await
        .is_err()
    {
        abort_handle.abort();
    }

    run_res
}

/// Show a warning about modules in the UI, which has not started yet.
#[expect(
    clippy::let_underscore_must_use,
    reason = "advisory UI warning; dropped when the UI channel is full or gone"
)]
fn warn_about_modules(update_tx: &Sender<InteractiveRuntimeUpdate>, message: String) {
    let _ = update_tx.try_send(InteractiveRuntimeUpdate::Engine(EngineEvent::Warning {
        code: "MODULE_SKIP".to_owned(),
        message,
    }));
}
