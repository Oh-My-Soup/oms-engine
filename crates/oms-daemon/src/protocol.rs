//! Length-prefixed JSON IPC framing (`uint32_be` length checked against `MAX_IPC_FRAME`
//! BEFORE allocation) and RPC envelopes for `oms-daemon`.

use std::{io::ErrorKind, time::Duration};

use oms_contracts::{EngineId, LeaseEpoch, SessionId};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::error::Category;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};

use crate::{
    auth_broker::{AuthSnapshotResponse, RedactedCredentialEntry, StoredCredentialInput},
    coordination::{MutexLeaseRecord, TranscriptIndexEntry},
    error::{DaemonError, DaemonErrorCode},
    leases::{LeaseHolder, MoveState, SessionLeaseRecord},
    proc_supervisor::ProcUnitSnapshot,
    slots::{SlotGrant, SlotLaneSnapshot},
    worker_host::{WorkerDescriptor, WorkerHealth, WorkerResponse},
};

/// Maximum permitted IPC JSON frame payload size (1 MiB), enforced BEFORE allocation.
pub const MAX_IPC_FRAME: usize = 1024 * 1024;

/// Longest time for the rest of a frame after its first byte, and for writing a frame. A peer that
/// stops in the middle of a frame, or never reads, would otherwise hold its connection forever.
const FRAME_DEADLINE: Duration = Duration::from_secs(10);

/// Inbound RPC request sent by [`crate::client::DaemonClient`] to [`crate::server::DaemonServer`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DaemonRequest {
    Ping,
    LeaseClaim {
        session_id: SessionId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        data_dir: Option<String>,
        holder: LeaseHolder,
        ttl_ms: u64,
    },
    LeaseHeartbeat {
        session_id: SessionId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        data_dir: Option<String>,
        engine_id: EngineId,
        lease_epoch: LeaseEpoch,
        ttl_ms: u64,
    },
    LeaseRelease {
        session_id: SessionId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        data_dir: Option<String>,
        engine_id: EngineId,
        lease_epoch: LeaseEpoch,
    },
    LeaseTakeover {
        session_id: SessionId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        data_dir: Option<String>,
        new_holder: LeaseHolder,
        ttl_ms: u64,
        reason: String,
    },
    LeaseFreeze {
        session_id: SessionId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        data_dir: Option<String>,
        tx_id: String,
    },
    LeaseThaw {
        session_id: SessionId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        data_dir: Option<String>,
        tx_id: String,
    },
    LeaseInspect {
        session_id: SessionId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        data_dir: Option<String>,
    },
    LeaseValidateMutation {
        session_id: SessionId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        data_dir: Option<String>,
        engine_id: EngineId,
        lease_epoch: LeaseEpoch,
    },
    BeginSelfUpgrade,
    SlotAcquire {
        lane_key: String,
        max_concurrency: usize,
    },
    SlotRelease {
        lease_id: u64,
    },
    SlotStatus {
        lane_key: String,
    },
    AuthUpsertCredential {
        record: StoredCredentialInput,
    },
    AuthSnapshot {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        if_none_match_etag: Option<u64>,
    },
    AuthBlockAccount {
        credential_id: String,
        cooldown_ms: u64,
        reason: String,
    },
    AuthRequestRefresh {
        credential_id: String,
    },
    LeaseList,
    ProcList,
    ProcInspect {
        unit_id: String,
    },
    ProcLogs {
        unit_id: String,
        max_lines: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grep: Option<String>,
    },
    ProcStop {
        unit_id: String,
    },
    MutexAcquire {
        name: String,
        holder_id: String,
        ttl_ms: u64,
    },
    MutexRenew {
        name: String,
        holder_id: String,
        lease_epoch: LeaseEpoch,
        ttl_ms: u64,
    },
    MutexRelease {
        name: String,
        holder_id: String,
        lease_epoch: LeaseEpoch,
    },
    MutexInspect {
        name: String,
    },
    TranscriptUpsert {
        entry: TranscriptIndexEntry,
    },
    TranscriptList {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workspace_root: Option<String>,
        limit: usize,
    },
    TranscriptRemove {
        session_id: SessionId,
    },
    TranscriptRelocateWorkspace {
        old_root: String,
        new_root: String,
    },
    WorkerList,
    WorkerHealth {
        worker: String,
    },
    WorkerDispatch {
        worker: String,
        worker_op: String,
        payload: serde_json::Value,
    },
}

/// Outbound RPC response returned by [`crate::server::DaemonServer`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DaemonResponse {
    Pong {
        daemon_pid: u32,
    },
    LeaseGranted(SessionLeaseRecord),
    LeaseReleased {
        session_id: SessionId,
    },
    LeaseInspected {
        record: Option<SessionLeaseRecord>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        server_now_unix_ms: Option<u64>,
    },
    MoveStateUpdated {
        session_id: SessionId,
        move_state: MoveState,
    },
    MutationAdmitted {
        session_id: SessionId,
        lease_epoch: LeaseEpoch,
    },
    SelfUpgradeAllowed,
    SlotGranted(SlotGrant),
    SlotReleased {
        lease_id: u64,
    },
    SlotLaneStatus(SlotLaneSnapshot),
    AuthUpdated {
        etag: u64,
    },
    AuthSnapshot(AuthSnapshotResponse),
    AuthRefreshed(RedactedCredentialEntry),
    LeasesListed {
        records: Vec<SessionLeaseRecord>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        server_now_unix_ms: Option<u64>,
    },
    ProcUnitStatus(ProcUnitSnapshot),
    ProcUnitsListed {
        units: Vec<ProcUnitSnapshot>,
    },
    ProcUnitInspected {
        unit: Option<ProcUnitSnapshot>,
    },
    ProcUnitLogs {
        unit_id: String,
        lines: Vec<String>,
    },
    MutexGranted(MutexLeaseRecord),
    MutexReleased {
        name: String,
    },
    MutexInspected {
        record: Option<MutexLeaseRecord>,
    },
    TranscriptUpdated {
        session_id: SessionId,
    },
    TranscriptsListed {
        entries: Vec<TranscriptIndexEntry>,
    },
    TranscriptRemoved {
        session_id: SessionId,
        removed: bool,
    },
    TranscriptWorkspaceRelocated {
        updated_count: usize,
    },
    WorkersListed {
        workers: Vec<WorkerDescriptor>,
    },
    WorkerHealth(WorkerHealth),
    WorkerDispatched(WorkerResponse),
    Error {
        code: DaemonErrorCode,
        message: String,
    },
}

/// Serialize a value to JSON bytes enforcing [`MAX_IPC_FRAME`].
pub(crate) fn encode_json_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, DaemonError> {
    let payload = serde_json::to_vec(value)
        .map_err(|error| DaemonError::MalformedFrame(format!("JSON serialize error: {error}")))?;
    if payload.len() > MAX_IPC_FRAME {
        return Err(DaemonError::FrameTooLarge {
            len: payload.len(),
            max: MAX_IPC_FRAME,
        });
    }
    Ok(payload)
}

/// Deserialize a JSON frame payload into `T`.
///
/// The error only says what kind of mistake is where. The text of `serde_json` repeats values of
/// the frame, which can be a token of a credential.
pub(crate) fn decode_json_frame<T: DeserializeOwned>(payload: &[u8]) -> Result<T, DaemonError> {
    if payload.len() > MAX_IPC_FRAME {
        return Err(DaemonError::FrameTooLarge {
            len: payload.len(),
            max: MAX_IPC_FRAME,
        });
    }
    serde_json::from_slice(payload).map_err(|error| {
        let problem = match error.classify() {
            Category::Data => "the content does not match the protocol",
            Category::Syntax | Category::Eof | Category::Io => "invalid JSON",
        };
        DaemonError::MalformedFrame(format!(
            "JSON deserialize error: {problem} at line {} column {}",
            error.line(),
            error.column()
        ))
    })
}

/// Write a `uint32_be` length-prefixed payload frame, enforcing [`MAX_IPC_FRAME`].
///
/// Fails if the peer does not take the whole frame within 10 seconds.
pub async fn write_ipc_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), DaemonError> {
    if payload.is_empty() {
        return Err(DaemonError::MalformedFrame(
            "IPC frame payload must not be empty".to_owned(),
        ));
    }
    let len_be = match u32::try_from(payload.len()) {
        Ok(len) if payload.len() <= MAX_IPC_FRAME => len.to_be_bytes(),
        _ => {
            return Err(DaemonError::FrameTooLarge {
                len: payload.len(),
                max: MAX_IPC_FRAME,
            });
        }
    };
    let write = async {
        writer.write_all(&len_be).await?;
        writer.write_all(payload).await?;
        writer.flush().await
    };
    match timeout(FRAME_DEADLINE, write).await {
        Ok(written) => written.map_err(|error| DaemonError::Io(error.to_string())),
        Err(_elapsed) => Err(DaemonError::Io(format!(
            "the peer did not read an IPC frame within {} seconds",
            FRAME_DEADLINE.as_secs()
        ))),
    }
}

/// Read a single `uint32_be` length-prefixed IPC frame.
///
/// **Security invariant**: Checks the 4-byte `uint32_be` header against [`MAX_IPC_FRAME`]
/// **BEFORE** allocating the payload buffer so a hostile peer cannot trigger OOM.
/// Returns `Ok(None)` on clean EOF before reading the first byte of the header.
///
/// Waits without limit for the first byte. The rest of the frame must follow within 10 seconds.
pub async fn read_ipc_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<Vec<u8>>, DaemonError> {
    let mut first = [0u8; 1];
    let n = reader
        .read(&mut first)
        .await
        .map_err(|error| DaemonError::Io(error.to_string()))?;
    if n == 0 {
        return Ok(None);
    }
    match timeout(FRAME_DEADLINE, read_after_first_byte(first, reader)).await {
        Ok(payload) => payload.map(Some),
        Err(_elapsed) => Err(DaemonError::Io(format!(
            "an IPC frame was not complete within {} seconds",
            FRAME_DEADLINE.as_secs()
        ))),
    }
}

async fn read_after_first_byte<R: AsyncRead + Unpin>(
    [first]: [u8; 1],
    reader: &mut R,
) -> Result<Vec<u8>, DaemonError> {
    let mut rest = [0u8; 3];
    reader
        .read_exact(&mut rest)
        .await
        .map_err(|error| match error.kind() {
            ErrorKind::UnexpectedEof => DaemonError::MalformedFrame(
                "unexpected EOF reading 4-byte IPC length header".to_owned(),
            ),
            _ => DaemonError::Io(error.to_string()),
        })?;
    let [second, third, fourth] = rest;
    let frame_len = u32::from_be_bytes([first, second, third, fourth]) as usize;
    if frame_len == 0 {
        return Err(DaemonError::MalformedFrame(
            "zero-length IPC frame rejected".to_owned(),
        ));
    }
    // Check MAX_IPC_FRAME strictly BEFORE allocating `Vec`!
    if frame_len > MAX_IPC_FRAME {
        return Err(DaemonError::FrameTooLarge {
            len: frame_len,
            max: MAX_IPC_FRAME,
        });
    }

    let mut payload = vec![0u8; frame_len];
    reader
        .read_exact(&mut payload)
        .await
        .map_err(|error| DaemonError::Io(format!("truncated IPC frame payload: {error}")))?;
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use tokio::io::duplex;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_peer_that_stops_inside_a_frame_is_given_up() {
        for sent in [&[0u8, 0][..], &[0, 0, 0, 9, b'{']] {
            let (mut near, mut far) = duplex(64);
            far.write_all(sent).await.unwrap();
            let error = read_ipc_frame(&mut near).await.unwrap_err();
            assert!(
                matches!(&error, DaemonError::Io(text) if text.contains("not complete")),
                "{error}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_that_never_reads_is_given_up() {
        let (mut near, _far) = duplex(64);
        let error = write_ipc_frame(&mut near, &[b'x'; 4096]).await.unwrap_err();
        assert!(
            matches!(&error, DaemonError::Io(text) if text.contains("did not read")),
            "{error}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_idle_peer_may_wait_before_a_frame() {
        let (mut near, mut far) = duplex(64);
        let idle = async {
            tokio::time::sleep(FRAME_DEADLINE.saturating_mul(10)).await;
            write_ipc_frame(&mut far, b"{}").await.unwrap();
        };
        let (frame, ()) = tokio::join!(read_ipc_frame(&mut near), idle);
        assert_eq!(frame.unwrap().as_deref(), Some(&b"{}"[..]));
    }

    #[test]
    fn a_decode_error_does_not_repeat_the_frame() {
        for request in [
            r#"{"op":"auth_upsert_credential","record":"rt-secret"}"#,
            r#"{"op":"rt-secret"}"#,
        ] {
            let error = decode_json_frame::<DaemonRequest>(request.as_bytes()).unwrap_err();
            assert!(!error.to_string().contains("rt-secret"), "{error}");
        }
    }

    #[test]
    fn lease_requests_omit_none_data_dir_and_accept_legacy_frames_without_data_dir() {
        let legacy_json = br#"{"op":"lease_inspect","session_id":7}"#;
        let decoded: DaemonRequest = decode_json_frame(legacy_json).unwrap();
        assert!(matches!(
            decoded,
            DaemonRequest::LeaseInspect {
                session_id,
                data_dir: None,
            } if session_id == SessionId::new(7)
        ));

        let encoded = encode_json_frame(&DaemonRequest::LeaseInspect {
            session_id: SessionId::new(7),
            data_dir: None,
        })
        .unwrap();
        let text = String::from_utf8(encoded).unwrap();
        assert!(
            !text.contains("data_dir"),
            "None data_dir must stay omitted on the wire for backwards compatibility: {text}"
        );

        let scoped = encode_json_frame(&DaemonRequest::LeaseInspect {
            session_id: SessionId::new(7),
            data_dir: Some("/profiles/alpha".to_owned()),
        })
        .unwrap();
        let decoded_scoped: DaemonRequest = decode_json_frame(&scoped).unwrap();
        assert!(matches!(
            decoded_scoped,
            DaemonRequest::LeaseInspect {
                session_id,
                data_dir: Some(ref dir),
            } if session_id == SessionId::new(7) && dir == "/profiles/alpha"
        ));
    }
}
