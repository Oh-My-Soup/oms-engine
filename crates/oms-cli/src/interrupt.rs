//! Waits for the user or the system to ask the program to stop.

use std::future::pending;

use oms_platform_user::Termination;

/// Resolve at the next Ctrl-C, SIGTERM or SIGHUP, or on Windows when the console sends the event for
/// Ctrl-C, Ctrl-Break or the end of the console. Never resolves if no handler can be installed; the
/// signal then ends the process as usual.
pub(crate) async fn wait_for_interrupt() {
    match Termination::listen() {
        Ok(mut termination) => termination.received().await,
        Err(_) => pending().await,
    }
}
