//! Stores what is left of a session before the program exits.

use std::{future::Future, time::Duration};

use oms_admin::terminal_text::clean_terminal_text;
use oms_runtime::{RuntimeError, SessionCoordinator};
use oms_security_runtime::StreamingLiteralRedactor;

use crate::redaction::scrub_text_with_optional_redactor;

/// Longest wait for the memory backend at exit.
pub(crate) const RETENTION_FLUSH_LIMIT: Duration = Duration::from_secs(5);

/// Longest wait at exit for tools that were cancelled and have not answered yet.
pub(crate) const LATE_ANSWER_LIMIT: Duration = Duration::from_secs(2);

/// Journal the answers of tools whose run was interrupted. Call it before the tools are stopped.
/// Returns a warning if that failed.
pub(crate) async fn record_late_answers(
    coordinator: &mut SessionCoordinator,
    redactor: Option<&StreamingLiteralRedactor>,
) -> Option<String> {
    let error = coordinator
        .finish_late_evidence(LATE_ANSWER_LIMIT)
        .await
        .err()?;
    Some(safe_warning(
        &format!("late tool answers were not recorded: {error}"),
        redactor,
    ))
}

/// Deliver the pending memory records. Returns a warning if some may be left. Those stay in the
/// session database and are delivered when the session is resumed.
pub(crate) async fn flush_retention(
    coordinator: &SessionCoordinator,
    redactor: Option<&StreamingLiteralRedactor>,
) -> Option<String> {
    flush_within(RETENTION_FLUSH_LIMIT, coordinator.drain_pending_retention())
        .await
        .map(|warning| safe_warning(&warning, redactor))
}

fn safe_warning(warning: &str, redactor: Option<&StreamingLiteralRedactor>) -> String {
    clean_terminal_text(&scrub_text_with_optional_redactor(redactor, warning))
}

async fn flush_within(
    limit: Duration,
    flush: impl Future<Output = Result<usize, RuntimeError>>,
) -> Option<String> {
    let problem = match tokio::time::timeout(limit, flush).await {
        Ok(Ok(_delivered)) => return None,
        Ok(Err(error)) => format!("memory records were not stored: {error}"),
        Err(_) => format!(
            "memory records were not stored within {} seconds",
            limit.as_secs()
        ),
    };
    Some(format!(
        "{problem}; they stay pending until the session is resumed"
    ))
}

#[cfg(test)]
mod tests {
    use std::future::{pending, ready};

    use super::*;

    #[tokio::test]
    async fn a_flush_that_hangs_or_fails_gives_a_warning() {
        let limit = Duration::from_millis(20);
        let hanging = flush_within(limit, pending()).await.unwrap();
        assert!(hanging.contains("not stored within"), "{hanging}");
        let failed = flush_within(limit, ready(Err(RuntimeError::Cancelled)))
            .await
            .unwrap();
        assert!(failed.contains("not stored: "), "{failed}");
        assert_eq!(flush_within(limit, ready(Ok(3))).await, None);
    }
}
