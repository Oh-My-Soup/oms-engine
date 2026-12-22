//! Runs the prompts of the terminal UI, one turn after the other.

use std::{
    future::pending,
    pin::pin,
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

use oms_contracts::{EngineEvent, RunId};
use oms_frontend_tui::InteractiveRuntimeUpdate;
use oms_runtime::{ActiveRunHandle, RuntimeError, SessionCoordinator};
use oms_sdk::CancelSignal;
use oms_security_runtime::StreamingLiteralRedactor;

use crate::redaction::scrub_text_with_optional_redactor;

/// Run each prompt from the UI as one turn, until the UI closes or shutdown is signalled.
pub(crate) async fn run_tui_prompts(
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

pub(crate) async fn wait_for_shutdown(shutdown_rx: &mut tokio::sync::watch::Receiver<bool>) {
    if *shutdown_rx.borrow() {
        return;
    }
    while shutdown_rx.changed().await.is_ok() {
        if *shutdown_rx.borrow() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        sync::Arc,
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    use oms_contracts::{BranchId, EffectLifecycleState, EngineId, SessionId, TurnId};
    use oms_model_catalog::load_live_model_from_agent_dir;
    use oms_runtime::SessionCoordinatorConfig;
    use oms_sdk::SessionStore;
    use oms_security_runtime::LiveEpochFence;
    use oms_storage_sqlite::SqliteSessionStore;

    use super::*;
    use crate::openai_provider::build_any_openai_provider_from_loaded;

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
}
