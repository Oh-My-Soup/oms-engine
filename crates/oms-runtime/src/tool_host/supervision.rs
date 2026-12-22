//! Watches a running module: ends its process when the connection or the grant ends, and keeps the
//! end of its error output (RFC-0001 §4.2, §4.3).

use std::{
    collections::VecDeque,
    future::pending,
    sync::{Arc, Mutex as StdMutex, PoisonError},
    time::Duration,
};

use oms_confinement::ConfinedChild;
use oms_sdk::sanitize_terminal_text;
use oms_wire::RpcEndpoint;
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    sync::{Mutex, watch},
};

use super::module_grant::ModuleGrant;

/// How often the grant of a running module is checked while no call does it.
const GRANT_CHECK_INTERVAL: Duration = Duration::from_secs(1);

/// Bytes of error output that are kept of each module.
const STDERR_TAIL_BYTES: usize = 4 * 1024;

/// Kill the process tree of a module as soon as its connection is closed, for whatever reason,
/// or its grant ends. The module does not have to cooperate.
pub(super) async fn supervise(
    endpoint: Arc<RpcEndpoint>,
    child: Arc<Mutex<ConfinedChild>>,
    grant: Arc<ModuleGrant>,
) {
    tokio::select! {
        _closed = endpoint.closed() => {}
        () = grant.revoked() => endpoint.shutdown(),
        () = check_grant_regularly(&grant) => {}
    }
    #[expect(
        clippy::let_underscore_must_use,
        reason = "nobody is left to report to, and dropping the child retries a failed kill"
    )]
    let _ = child.lock().await.kill_tree().await;
}

/// Check the grant again and again, so that a revocation by another process also ends a module
/// that is idle or busy with one long call. Never returns.
async fn check_grant_regularly(grant: &Arc<ModuleGrant>) {
    if !grant.is_verified() {
        pending::<()>().await;
    }
    loop {
        tokio::time::sleep(GRANT_CHECK_INTERVAL).await;
        let grant = Arc::clone(grant);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a revocation is reported through `ModuleGrant::revoked`, and an unreadable store is tried again"
        )]
        let _ = tokio::task::spawn_blocking(move || grant.revalidate()).await;
    }
}

/// The last bytes that a module wrote to its error output.
#[derive(Default)]
pub(super) struct StderrTail {
    kept: StdMutex<KeptOutput>,
    /// Becomes `true` when the output has ended.
    ended: watch::Sender<bool>,
}

#[derive(Default)]
struct KeptOutput {
    bytes: VecDeque<u8>,
    dropped_start: bool,
}

impl StderrTail {
    /// Read `stderr` to its end, so that the module never blocks on a full pipe.
    pub(super) async fn drain(self: Arc<Self>, mut stderr: impl AsyncRead + Unpin) {
        let mut buffer = [0u8; 4096];
        while let Ok(length) = stderr.read(&mut buffer).await {
            let Some(chunk) = buffer.get(..length).filter(|chunk| !chunk.is_empty()) else {
                break;
            };
            self.push(chunk);
        }
        self.ended.send_replace(true);
    }

    /// Wait until the output has ended and everything is kept, but not longer than `limit`,
    /// because a process that outlives the module can hold the pipe open.
    pub(super) async fn wait_for_end(&self, limit: Duration) {
        let mut ended = self.ended.subscribe();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "after the limit the caller takes what has been read so far"
        )]
        let _ = tokio::time::timeout(limit, ended.wait_for(|ended| *ended)).await;
    }

    fn push(&self, chunk: &[u8]) {
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        kept.bytes.extend(chunk);
        let excess = kept.bytes.len().saturating_sub(STDERR_TAIL_BYTES);
        if excess > 0 {
            kept.bytes.drain(..excess);
            kept.dropped_start = true;
        }
    }

    /// The kept output as printable text. A first line that lost its start is left out, because it
    /// could hold a part of a secret that redaction no longer recognizes.
    pub(super) fn text(&self) -> String {
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        let dropped_start = kept.dropped_start;
        let bytes: &[u8] = kept.bytes.make_contiguous();
        let whole_lines = if dropped_start {
            bytes
                .iter()
                .position(|byte| *byte == b'\n')
                .and_then(|line_end| bytes.get(line_end..))
                .unwrap_or_default()
        } else {
            bytes
        };
        sanitize_terminal_text(&String::from_utf8_lossy(whole_lines))
            .trim()
            .to_owned()
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;

    use super::*;

    #[tokio::test]
    async fn stderr_is_read_to_the_end_and_only_whole_last_lines_are_kept() {
        let mut output = b"key=".to_vec();
        output.extend(b"x".repeat(1024 * 1024));
        output.extend(b"\nlast line\n");
        let tail = Arc::new(StderrTail::default());
        Arc::clone(&tail).drain(output.as_slice()).await;
        assert_eq!(tail.text(), "last line");
    }

    #[tokio::test]
    async fn short_stderr_is_kept_whole() {
        let tail = Arc::new(StderrTail::default());
        Arc::clone(&tail).drain(b"one\ntwo\n".as_slice()).await;
        assert_eq!(tail.text(), "one\ntwo");
    }

    #[tokio::test]
    async fn the_last_words_are_awaited() {
        let (mut module, pipe) = tokio::io::duplex(64);
        let tail = Arc::new(StderrTail::default());
        tokio::spawn(Arc::clone(&tail).drain(pipe));
        let last_words = async {
            tail.wait_for_end(Duration::from_secs(60)).await;
            tail.text()
        };
        let crash = async {
            module.write_all(b"out of memory\n").await.unwrap();
            drop(module);
        };
        let (text, ()) = tokio::join!(last_words, crash);
        assert_eq!(text, "out of memory");
    }
}
