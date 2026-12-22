//! Length-prefixed JSON IPC framing (`uint32_be` length checked against `MAX_IPC_FRAME`
//! BEFORE allocation) and RPC envelopes for `oms-daemon`.

use oms_contracts::{EngineId, LeaseEpoch, SessionId};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{
    auth_broker::{AuthSnapshotResponse, RedactedCredentialEntry, StoredCredentialInput},
    error::{DaemonError, DaemonErrorCode},
    leases::{LeaseHolder, MoveState, SessionLeaseRecord},
    slots::{SlotGrant, SlotLaneSnapshot},
};

/// Maximum permitted IPC JSON frame payload size (1 MiB), enforced BEFORE allocation.
pub const MAX_IPC_FRAME: usize = 1024 * 1024;

/// Inbound RPC request sent by [`crate::client::DaemonClient`] to [`crate::server::DaemonServer`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DaemonRequest {
    Ping,
    LeaseClaim {
        session_id: SessionId,
        holder: LeaseHolder,
        ttl_ms: u64,
    },
    LeaseHeartbeat {
        session_id: SessionId,
        engine_id: EngineId,
        lease_epoch: LeaseEpoch,
        ttl_ms: u64,
    },
    LeaseRelease {
        session_id: SessionId,
        engine_id: EngineId,
        lease_epoch: LeaseEpoch,
    },
    LeaseTakeover {
        session_id: SessionId,
        new_holder: LeaseHolder,
        ttl_ms: u64,
        reason: String,
    },
    LeaseFreeze {
        session_id: SessionId,
        tx_id: String,
    },
    LeaseThaw {
        session_id: SessionId,
        tx_id: String,
    },
    LeaseInspect {
        session_id: SessionId,
    },
    LeaseValidateMutation {
        session_id: SessionId,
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
    Error {
        code: DaemonErrorCode,
        message: String,
    },
}

/// Serialize a value to JSON bytes enforcing [`MAX_IPC_FRAME`].
pub fn encode_json_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, DaemonError> {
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
pub fn decode_json_frame<T: DeserializeOwned>(payload: &[u8]) -> Result<T, DaemonError> {
    if payload.len() > MAX_IPC_FRAME {
        return Err(DaemonError::FrameTooLarge {
            len: payload.len(),
            max: MAX_IPC_FRAME,
        });
    }
    serde_json::from_slice(payload)
        .map_err(|error| DaemonError::MalformedFrame(format!("JSON deserialize error: {error}")))
}

/// Write a `uint32_be` length-prefixed payload frame, enforcing [`MAX_IPC_FRAME`].
pub async fn write_ipc_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), DaemonError> {
    if payload.is_empty() {
        return Err(DaemonError::MalformedFrame(
            "IPC frame payload must not be empty".to_owned(),
        ));
    }
    if payload.len() > MAX_IPC_FRAME {
        return Err(DaemonError::FrameTooLarge {
            len: payload.len(),
            max: MAX_IPC_FRAME,
        });
    }
    let len_be = u32::try_from(payload.len())
        .map_err(|_| DaemonError::FrameTooLarge {
            len: payload.len(),
            max: MAX_IPC_FRAME,
        })?
        .to_be_bytes();
    writer
        .write_all(&len_be)
        .await
        .map_err(|error| DaemonError::Io(error.to_string()))?;
    writer
        .write_all(payload)
        .await
        .map_err(|error| DaemonError::Io(error.to_string()))?;
    writer
        .flush()
        .await
        .map_err(|error| DaemonError::Io(error.to_string()))?;
    Ok(())
}

/// Read a single `uint32_be` length-prefixed IPC frame.
///
/// **Security invariant**: Checks the 4-byte `uint32_be` header against [`MAX_IPC_FRAME`]
/// **BEFORE** allocating the payload buffer so a hostile peer cannot trigger OOM.
/// Returns `Ok(None)` on clean EOF before reading the first byte of the header.
pub async fn read_ipc_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<Vec<u8>>, DaemonError> {
    let mut header = [0u8; 4];
    let mut read_so_far = 0usize;
    while read_so_far < 4 {
        #[expect(
            clippy::indexing_slicing,
            reason = "the loop condition keeps read_so_far below the 4-byte header length"
        )]
        let n = reader
            .read(&mut header[read_so_far..])
            .await
            .map_err(|error| DaemonError::Io(error.to_string()))?;
        if n == 0 {
            if read_so_far == 0 {
                return Ok(None);
            }
            return Err(DaemonError::MalformedFrame(
                "unexpected EOF reading 4-byte IPC length header".to_owned(),
            ));
        }
        read_so_far += n;
    }

    let frame_len = u32::from_be_bytes(header) as usize;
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
    Ok(Some(payload))
}
