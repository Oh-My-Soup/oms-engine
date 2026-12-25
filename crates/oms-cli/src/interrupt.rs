//! Waits for the user or the system to ask the program to stop.

use std::{
    future::pending,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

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

/// Like [`wait_for_interrupt`], except `SIGINT` (or Windows `Ctrl+C`) is ignored while
/// `editor_active` is `true` so pressing `Ctrl+C` inside a foreground `$VISUAL`/`$EDITOR` child
/// never terminates the parent `oms tui` session. `SIGTERM`/`SIGHUP` (and Windows console
/// close/break/logoff/shutdown events) still resolve immediately.
pub(crate) async fn wait_for_interrupt_unless_editor_active(editor_active: Arc<AtomicBool>) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        let (Ok(mut interrupt), Ok(mut terminate), Ok(mut hangup)) = (
            signal(SignalKind::interrupt()),
            signal(SignalKind::terminate()),
            signal(SignalKind::hangup()),
        ) else {
            pending::<()>().await;
            return;
        };

        loop {
            tokio::select! {
                Some(()) = interrupt.recv() => {
                    if !editor_active.load(Ordering::SeqCst) {
                        return;
                    }
                }
                Some(()) = terminate.recv() => return,
                Some(()) = hangup.recv() => return,
            }
        }
    }

    #[cfg(windows)]
    {
        use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close, ctrl_logoff, ctrl_shutdown};

        let (
            Ok(mut interrupt),
            Ok(mut interrupt_group),
            Ok(mut close),
            Ok(mut logoff),
            Ok(mut shutdown),
        ) = (
            ctrl_c(),
            ctrl_break(),
            ctrl_close(),
            ctrl_logoff(),
            ctrl_shutdown(),
        )
        else {
            pending::<()>().await;
            return;
        };

        loop {
            tokio::select! {
                Some(()) = interrupt.recv() => {
                    if !editor_active.load(Ordering::SeqCst) {
                        return;
                    }
                }
                Some(()) = interrupt_group.recv() => return,
                Some(()) = close.recv() => return,
                Some(()) = logoff.recv() => return,
                Some(()) = shutdown.recv() => return,
            }
        }
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = editor_active;
        wait_for_interrupt().await;
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn editor_active_flag_shields_sigint_and_resumes_interruption_when_cleared() {
        use std::{
            process::Command,
            sync::{
                Arc,
                atomic::{AtomicBool, Ordering},
            },
            time::Duration,
        };

        use super::wait_for_interrupt_unless_editor_active;

        const PROBE_ENV: &str = "OMS_CLI_TEST_EDITOR_SIGINT_PROBE";
        if std::env::var_os(PROBE_ENV).is_some() {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build test runtime");
            rt.block_on(async {
                let flag = Arc::new(AtomicBool::new(true));
                let mut waiter =
                    tokio::spawn(wait_for_interrupt_unless_editor_active(Arc::clone(&flag)));
                tokio::time::sleep(Duration::from_millis(25)).await;

                // Deliver real SIGINT while editor_active == true: waiter MUST stay pending.
                let pid = std::process::id().to_string();
                let status = Command::new("kill")
                    .args(["-INT", &pid])
                    .status()
                    .expect("invoke kill -INT while active");
                assert!(status.success());
                assert!(
                    tokio::time::timeout(Duration::from_millis(80), &mut waiter)
                        .await
                        .is_err(),
                    "SIGINT must be ignored while editor_active is true"
                );

                // Clear flag and deliver real SIGINT again: waiter MUST resolve immediately.
                flag.store(false, Ordering::SeqCst);
                let status2 = Command::new("kill")
                    .args(["-INT", &pid])
                    .status()
                    .expect("invoke kill -INT after clearing");
                assert!(status2.success());
                tokio::time::timeout(Duration::from_secs(2), waiter)
                    .await
                    .expect("waiter should resolve after clearing editor_active")
                    .expect("waiter task should not panic");
            });
            return;
        }

        let output = Command::new(std::env::current_exe().expect("test exe path"))
            .args([
                "--exact",
                "interrupt::tests::editor_active_flag_shields_sigint_and_resumes_interruption_when_cleared",
                "--nocapture",
            ])
            .env(PROBE_ENV, "1")
            .output()
            .expect("spawn SIGINT probe subprocess");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "stdout: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
