//! Waits for the user or the system to ask the program to stop.

use std::future::pending;

use tokio::signal::{
    ctrl_c,
    unix::{SignalKind, signal},
};

/// Resolve at the next Ctrl-C or SIGTERM. Never resolves if no handler can be installed; the
/// signal then ends the process as usual.
pub(crate) async fn wait_for_interrupt() {
    let interrupted = async {
        if ctrl_c().await.is_err() {
            pending::<()>().await;
        }
    };
    let terminated = async {
        match signal(SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(_) => pending::<()>().await,
        }
    };
    tokio::select! {
        () = interrupted => {}
        () = terminated => {}
    }
}
