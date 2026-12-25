//! The storage committed something, but the coordinator did not get the answer or was not asked for
//! the rest of the run. The same coordinator then goes on.

use std::{
    future::{Future, poll_fn},
    pin::pin,
    sync::mpsc,
    task::Poll,
};

use oms_contracts::{InjectionReceipt, JournalEntry, TrajectoryEvent};
use oms_runtime::{CrashFaultPoint, SqliteReplayPayloadStore};
use oms_sdk::{SessionStore, TrajectoryObserver};
use tokio::{runtime::Builder, task::spawn_blocking};

use super::{
    Arc, AtomicBool, AtomicUsize, BRANCH, ExecutionContextScope, Notify, Ordering, PromptRegion,
    ProviderTurnResult, Reply, SESSION, SdkError, SqliteSessionStore, TestProvider, async_trait,
    engine, memory_with, provider_calls::attachment, text_turn, touch_tools, touch_turn,
};

/// Run `test` where only one thread does storage work, so that [`drop_while_storing`] can decide
/// when that work happens.
fn with_one_storage_thread(test: impl Future<Output = ()>) {
    Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap()
        .block_on(test);
}

/// Poll `operation` until it waits for the storage, drop it there, and then let the storage finish
/// its work.
async fn drop_while_storing(operation: impl Future) {
    let (release, released) = mpsc::channel::<()>();
    let occupied = spawn_blocking(move || released.recv().unwrap());
    tokio::select! {
        biased;
        _ = operation => panic!("the storage thread is occupied"),
        () = std::future::ready(()) => {}
    }
    release.send(()).unwrap();
    occupied.await.unwrap();
    // The storage thread takes its work in order, so the dropped work is done after this.
    spawn_blocking(|| ()).await.unwrap();
}

/// Poll `operation` at most `polls` times and drop it then. Returns whether it was done. After the
/// first poll, each one follows an answer of the storage.
async fn drop_after(polls: usize, operation: impl Future) -> bool {
    let mut operation = pin!(operation);
    let mut left = polls;
    poll_fn(|context| {
        if left == 0 {
            return Poll::Ready(false);
        }
        left -= 1;
        operation.as_mut().poll(context).map(|_| true)
    })
    .await
}

#[test]
fn a_rewind_whose_caller_left_is_complete_or_did_not_happen() {
    with_one_storage_thread(async {
        for polls in 1.. {
            let store = SqliteSessionStore::open_in_memory().unwrap();
            let answers = ["one", "two", "three"].map(|text| Reply::Turn(text_turn(text)));
            let provider = TestProvider::new(answers.into());
            let mut session = engine(&store, &provider).create_session().await.unwrap();
            session.run_turn("one").await.unwrap();
            session.run_turn("two").await.unwrap();

            let is_done = drop_after(polls, session.rewind_to_entry(2, None)).await;
            session.run_turn("three").await.unwrap();

            let branch = session.branch_id();
            let header = store.load_header(SESSION).await.unwrap().unwrap();
            assert_eq!(header.active_branch_id, branch, "after {polls} polls");
            assert_eq!(
                store.load_transcript(SESSION, branch).await.unwrap(),
                session.transcript(),
                "after {polls} polls"
            );
            if is_done {
                assert_ne!(branch, BRANCH);
                assert_eq!(session.transcript().len(), 4);
                break;
            }
        }
    });
}

#[test]
fn a_compaction_whose_caller_left_is_used_by_the_next_run() {
    with_one_storage_thread(async {
        let store = SqliteSessionStore::open_in_memory().unwrap();
        let long = "many words ".repeat(200);
        let provider = TestProvider::new(vec![
            Reply::Turn(text_turn(&long)),
            Reply::Turn(text_turn(&long)),
            Reply::Turn(text_turn("done")),
        ]);
        let mut session = engine(&store, &provider).create_session().await.unwrap();
        session.run_turn("one").await.unwrap();
        session.run_turn("two").await.unwrap();
        let before = store.load_transcript(SESSION, BRANCH).await.unwrap().len();

        drop_while_storing(session.compact_session(1_000)).await;
        let stored = store.load_transcript(SESSION, BRANCH).await.unwrap();
        assert_eq!(stored.len(), before + 1, "the epoch was committed");
        assert!(session.active_compacted_transcript().is_none());

        assert_eq!(session.run_turn("three").await.unwrap().final_text, "done");
        assert!(session.active_compacted_transcript().is_some());
        let sent = provider.plans().pop().unwrap().messages;
        assert!(
            !serde_json::to_string(&sent[0]).unwrap().contains(&long)
                && sent.len() < session.transcript().len(),
            "the request uses the compacted projection"
        );
        assert_eq!(
            store.load_transcript(SESSION, BRANCH).await.unwrap(),
            session.transcript()
        );
    });
}

#[test]
fn a_deletion_whose_caller_left_holds_for_the_next_run() {
    with_one_storage_thread(async {
        let store = SqliteSessionStore::open_in_memory().unwrap();
        let (memory, loader) = memory_with(&[PromptRegion::SessionStartMemory]);
        let provider = TestProvider::new(Vec::new());
        let mut session = engine(&store, &provider)
            .with_memory(memory, Some(loader))
            .create_session()
            .await
            .unwrap();
        let payloads = SqliteReplayPayloadStore::new(store.clone(), SESSION);
        let first = ProviderTurnResult {
            replay_attachments: vec![attachment(&payloads, b"quotes the memory")],
            ..text_turn("one")
        };
        provider
            .replies
            .lock()
            .unwrap()
            .extend([Reply::Turn(first), Reply::Turn(text_turn("done"))]);
        session.run_turn("one").await.unwrap();
        assert_eq!(provider.plans()[0].rendered_contributions.len(), 1);

        let scope = ExecutionContextScope::Session {
            session_id: SESSION,
            branch_id: BRANCH,
        };
        drop_while_storing(session.erase_memory_scope(&scope)).await;

        assert_eq!(session.run_turn("two").await.unwrap().final_text, "done");
        let sent = &provider.plans()[1];
        assert_eq!(sent.rendered_contributions, [] as [InjectionReceipt; 0]);
        assert_eq!(
            sent.replay_attachments,
            [] as [oms_contracts::ReplayAttachment; 0]
        );
    });
}

#[tokio::test]
async fn compaction_first_adopts_the_response_of_an_interrupted_run() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = TestProvider::new(vec![Reply::Turn(text_turn("the answer"))]);
    let mut session = engine(&store, &provider)
        .with_crash_hook(CrashFaultPoint::AfterProviderResponseBeforeAdoption)
        .create_session()
        .await
        .unwrap();
    session.run_turn("one").await.unwrap_err();
    session.set_crash_hook(None);

    session.compact_session(100_000).await.unwrap();
    assert_eq!(
        store.load_pending_provider_outcomes(SESSION).unwrap(),
        [] as [JournalEntry; 0]
    );
    assert_eq!(
        session.transcript().last().unwrap().content,
        text_turn("the answer").assistant_content
    );
}

/// Waits forever the first time that a tool result is reported.
struct HangingObserver {
    armed: AtomicBool,
    hanging: Notify,
}

#[async_trait]
impl TrajectoryObserver for HangingObserver {
    fn observer_id(&self) -> &'static str {
        "hanging"
    }

    async fn observe(&self, event: TrajectoryEvent) -> Result<(), SdkError> {
        if event.category == "tool_result" && self.armed.swap(false, Ordering::SeqCst) {
            self.hanging.notify_one();
            std::future::pending::<()>().await;
        }
        Ok(())
    }
}

/// The run ends right after it committed a tool exchange: because the answer of the storage was
/// lost, or because the caller dropped the run while an observer was busy.
#[tokio::test]
async fn an_exchange_counts_as_sent_as_soon_as_it_is_committed() {
    for answer_lost in [true, false] {
        let store = SqliteSessionStore::open_in_memory().unwrap();
        let (memory, loader) = memory_with(&[
            PromptRegion::SessionStartMemory,
            PromptRegion::SessionStartMemory,
        ]);
        let later_note = memory.contributions.lock().unwrap().pop().unwrap();
        let observer = Arc::new(HangingObserver {
            armed: AtomicBool::new(!answer_lost),
            hanging: Notify::new(),
        });
        let provider = TestProvider::new(Vec::new());
        let mut session = engine(&store, &provider)
            .with_tools(touch_tools(&Arc::new(AtomicUsize::new(0))))
            .with_memory(memory.clone(), Some(loader))
            .with_observer(observer.clone())
            .create_session()
            .await
            .unwrap();
        let payloads = SqliteReplayPayloadStore::new(store.clone(), SESSION);
        let kept = attachment(&payloads, b"signed thinking");
        let exchange = ProviderTurnResult {
            replay_attachments: vec![kept.clone()],
            ..touch_turn(&["call_a"])
        };
        provider
            .replies
            .lock()
            .unwrap()
            .extend([Reply::Turn(exchange), Reply::Turn(text_turn("done"))]);

        if answer_lost {
            session.set_crash_hook(Some(CrashFaultPoint::AfterExchangeCommit));
            session.run_turn("one").await.unwrap_err();
            session.set_crash_hook(None);
        } else {
            tokio::select! {
                ended = session.run_turn("one") => panic!("unexpected end {ended:?}"),
                () = observer.hanging.notified() => {}
            }
        }

        // Session memory is frozen once it was sent, so the new note is not for this session.
        memory.contributions.lock().unwrap().push(later_note);
        assert_eq!(session.run_turn("two").await.unwrap().final_text, "done");
        let plans = provider.plans();
        let sent = &plans[1];
        assert_eq!(sent.replay_attachments, [kept], "{answer_lost}");
        let sent_notes: Vec<&str> = sent
            .rendered_contributions
            .iter()
            .map(|receipt| receipt.injection_id.as_str())
            .collect();
        let first_notes: Vec<&str> = plans[0]
            .rendered_contributions
            .iter()
            .map(|receipt| receipt.injection_id.as_str())
            .collect();
        assert_eq!(first_notes.len(), 1);
        assert_eq!(sent_notes, first_notes, "{answer_lost}");
    }
}

#[tokio::test]
async fn a_dropped_run_is_not_shown_as_active() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = TestProvider::new(vec![Reply::Hang]);
    let mut session = engine(&store, &provider).create_session().await.unwrap();
    let shown = session.active_run_tracker();
    tokio::select! {
        ended = session.run_turn("one") => panic!("unexpected end {ended:?}"),
        () = async {
            provider.hanging.notified().await;
            assert!(shown.lock().unwrap().is_some());
        } => {}
    }
    assert!(session.active_run().is_none());
}
