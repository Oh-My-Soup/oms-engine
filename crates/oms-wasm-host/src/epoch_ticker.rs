//! Advances the epoch of a Wasmtime engine, which is what interrupts a guest that never yields.

use std::{
    sync::mpsc::{self, RecvTimeoutError},
    thread::{self, JoinHandle},
    time::Duration,
};

use wasmtime::Engine;

use crate::error::WasmHostError;

/// Calls [`Engine::increment_epoch`] once per interval until it is dropped.
///
/// It has a thread of its own, so that a guest that keeps the threads of the async runtime busy is
/// still interrupted.
pub(crate) struct EpochTicker {
    /// `None` only while it is being dropped. The thread ends when the sender is gone.
    alive: Option<mpsc::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl EpochTicker {
    pub(crate) fn start(engine: Engine, interval: Duration) -> Result<Self, WasmHostError> {
        let (alive, dropped) = mpsc::channel();
        let thread = thread::Builder::new()
            .name("oms-wasm-epoch-ticker".to_owned())
            .spawn(move || {
                while dropped.recv_timeout(interval) == Err(RecvTimeoutError::Timeout) {
                    engine.increment_epoch();
                }
            })
            .map_err(|err| {
                WasmHostError::Io(format!("failed to spawn wasm epoch ticker thread: {err}"))
            })?;
        Ok(Self {
            alive: Some(alive),
            thread: Some(thread),
        })
    }
}

impl Drop for EpochTicker {
    fn drop(&mut self) {
        self.alive = None;
        if let Some(thread) = self.thread.take() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a drop cannot report that the thread panicked"
            )]
            let _ = thread.join();
        }
    }
}
