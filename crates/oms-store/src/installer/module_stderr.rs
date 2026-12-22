//! Reads the error output of a module during the install check.

use std::{collections::VecDeque, time::Duration};

use oms_sdk::sanitize_terminal_text;
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    task::JoinHandle,
    time::timeout,
};

/// Bytes of error output that are kept.
const TAIL_BYTES: usize = 4 * 1024;

/// How long to wait for the end of the output after the module was killed.
const END_TIMEOUT: Duration = Duration::from_secs(1);

/// Reads the error output in the background, so that the module never blocks on a full pipe.
pub(super) struct ModuleStderr {
    reader: JoinHandle<String>,
}

impl ModuleStderr {
    pub(super) fn read(stderr: impl AsyncRead + Send + Unpin + 'static) -> Self {
        Self {
            reader: tokio::spawn(read_tail(stderr)),
        }
    }

    /// The last lines as printable text. Call this after the module was killed.
    pub(super) async fn last_lines(mut self) -> String {
        if let Ok(tail) = timeout(END_TIMEOUT, &mut self.reader).await {
            tail.unwrap_or_default()
        } else {
            self.reader.abort();
            String::new()
        }
    }
}

/// Read to the end and keep the last [`TAIL_BYTES`]. A first line that lost its start is left out.
async fn read_tail(mut stderr: impl AsyncRead + Unpin) -> String {
    let mut kept: VecDeque<u8> = VecDeque::new();
    let mut lost_start = false;
    let mut buffer = [0u8; 4096];
    while let Ok(length) = stderr.read(&mut buffer).await {
        let Some(chunk) = buffer.get(..length).filter(|chunk| !chunk.is_empty()) else {
            break;
        };
        kept.extend(chunk);
        let excess = kept.len().saturating_sub(TAIL_BYTES);
        if excess > 0 {
            kept.drain(..excess);
            lost_start = true;
        }
    }
    let bytes: &[u8] = kept.make_contiguous();
    let whole_lines = if lost_start {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_whole_last_lines_are_kept() {
        let mut output = vec![b'x'; 1024 * 1024];
        output.extend(b"\nlast line\n");
        assert_eq!(read_tail(output.as_slice()).await, "last line");
        assert_eq!(read_tail(b"one\ntwo\n".as_slice()).await, "one\ntwo");
    }
}
