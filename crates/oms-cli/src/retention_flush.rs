//! Stores what is left of a session before the program exits.

use std::{future::Future, time::Duration};

use oms_admin::terminal_text::clean_terminal_text;
use oms_runtime::{RuntimeError, SessionCoordinator};
use oms_security_runtime::StreamingLiteralRedactor;

use crate::redaction::scrub_text_with_optional_redactor;

/// Longest wait for the memory backend at exit.
pub(crate) const RETENTION_FLUSH_LIMIT: Duration = Duration::from_secs(5);

/// Journal tool answers that came late, and deliver the pending memory records. Returns a warning if some may be left. Those stay
/// in the session database and are delivered when the session is resumed.
pub(crate) async fn flush_retention(
    coordinator: &mut SessionCoordinator,
    redactor: Option<&StreamingLiteralRedactor>,
) -> Option<String> {
    let late_answers = coordinator
        .journal_late_evidence()
        .await
        .err()
        .map(|error| format!("late tool answers were not recorded: {error}"));
    let pending_records =
        flush_within(RETENTION_FLUSH_LIMIT, coordinator.drain_pending_retention()).await;
    let warnings: Vec<String> = late_answers.into_iter().chain(pending_records).collect();
    if warnings.is_empty() {
        return None;
    }
    Some(clean_terminal_text(&scrub_text_with_optional_redactor(
        redactor,
        &warnings.join("; "),
    )))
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
