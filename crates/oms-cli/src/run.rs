//! `oms run`: one durable turn without the terminal UI.

use std::{
    io::{stderr, stdout},
    pin::pin,
    sync::{Arc, Mutex},
};

use oms_admin::{
    context_scope::parse_context_scope,
    json_output::print_json,
    terminal_text::{clean_terminal_text, escape_json_controls},
};
use oms_contracts::{AuthorizationDomain, BranchId, LeaseEpoch, ResourceHandleId, SessionId};
use oms_memory_local::LocalMemorySystem;
use oms_model_catalog::{
    default_oms_agent_dir, load_default_oms_live_model, load_live_model_from_agent_dir,
};
use oms_platform_user::{home_dir, private::create_dir_all};
use oms_provider_openai::ThinkingCallback;
use oms_runtime::{
    AutoApproveTrustedChannel, DenyAllApprovalChannel, RuntimeError, SessionCoordinator,
    SessionCoordinatorConfig, ToolHost, ToolRegistry, TurnSummary, WasmComponentConfig,
    readonly_workspace_authority_layers,
};
use oms_sdk::{CancelSignal, SdkError};
use oms_security_runtime::{BrokeredRoot, ConfinedFsCapBroker, LiveEpochFence, LiveEpochs};
use oms_storage_sqlite::SqliteSessionStore;
use oms_store::{HostGrantStore, StoreManager, execution_context_key, project_context_scope};
use serde::Serialize;

use crate::{
    CliResult,
    cli_args::RunArgs,
    env_key_provider::{RunProvider, build_env_key_provider},
    event_printer::{Printed, print_events, show, show_answer},
    interrupt::wait_for_interrupt,
    openai_provider::{
        apply_catalog_overrides, build_any_openai_provider_from_loaded, parse_cli_api_flag,
        provider_capabilities,
    },
    redaction::scrub_text_with_optional_redactor,
    retention_flush::{flush_retention, record_late_answers},
    session_choice::next_unused_session_id,
    workspace_policy::{is_inside, reject_workspace_with_home, workspace_instructions},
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
        (None, false) => next_unused_session_id(&session_store).await?,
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

    let (provider, provider_needs, effective_model, redactor): RunProvider = if args.oms_catalog {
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

        let ws_instructions = workspace_instructions(&ws_handle);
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
        build_env_key_provider(
            &args,
            api_flag_override,
            &epochs,
            &session_store,
            session_id,
            thinking_cb,
        )?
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
    coord_cfg.system_instructions = workspace_instructions(&ws_handle);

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
    let effective_daemon_socket = args.daemon_socket.clone().or_else(|| {
        oms_daemon::default_daemon_socket_path()
            .ok()
            .filter(|path| path.exists())
    });
    if let Some(sock) = effective_daemon_socket {
        builder = builder.with_daemon_socket(sock);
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
    let event_rx = coordinator.subscribe_events();
    let stream_human_stdout = !json_output;
    let event_task = tokio::spawn(print_events(
        event_rx,
        stream_human_stdout,
        stdout(),
        stderr(),
    ));

    // 10. Execute turn & ALWAYS shut down confined tool processes cleanly.
    let turn_res = run_turn_until_interrupted(&mut coordinator, &args.prompt).await;
    let evidence_warning = record_late_answers(&mut coordinator, output_redactor.as_ref()).await;
    let shutdown_tools_res = coordinator.tools().shutdown_confined_tools().await;
    let shutdown_host_res = tool_host.shutdown_all().await;
    let retention_warning = flush_retention(&coordinator, output_redactor.as_ref()).await;
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort daemon lease release during CLI teardown"
    )]
    let _ = coordinator.release_daemon_lease().await;
    drop(coordinator);
    // A panic of the printer has already printed its message.
    let mut printed = event_task.await.unwrap_or(Printed {
        is_complete: false,
        answer: Ok(()),
    });
    if stream_human_stdout {
        for warning in evidence_warning.iter().chain(&retention_warning) {
            show(&mut stderr(), &format_args!("warning: {warning}\n"));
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
        if !printed.is_complete && printed.answer.is_ok() {
            show(
                &mut stderr(),
                &"[warning:stream_reconciled] the answer above has gaps; complete answer:\n",
            );
            show_answer(
                &mut printed.answer,
                &mut stdout(),
                &format_args!("{}\n", clean_terminal_text(&out.final_text)),
            );
        }
        if let Some(ref thought) = out.thinking_summary {
            show(
                &mut stderr(),
                &format_args!("[thinking] {}\n", clean_terminal_text(thought)),
            );
        }
        let summary_json = serde_json::to_string(&out)
            .map_err(|error| format!("failed to serialize summary JSON: {error}"))?;
        show(
            &mut stderr(),
            &format_args!("{}\n", escape_json_controls(&summary_json)),
        );
        printed
            .answer
            .map_err(|error| format!("failed to write to stdout: {error}"))?;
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
}
