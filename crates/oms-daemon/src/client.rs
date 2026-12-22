//! Typed async IPC client (`DaemonClient`) speaking length-prefixed JSON frames to
//! [`crate::server::DaemonServer`].

use std::path::Path;

use oms_contracts::{EngineId, LeaseEpoch, SessionId};
use oms_platform_ipc::LocalStream;

use crate::{
    auth_broker::{AuthSnapshotResponse, RedactedCredentialEntry, StoredCredentialInput},
    error::DaemonError,
    leases::{LeaseHolder, MoveState, SessionLeaseRecord},
    protocol::{
        DaemonRequest, DaemonResponse, decode_json_frame, encode_json_frame, read_ipc_frame,
        write_ipc_frame,
    },
    slots::{SlotGrant, SlotLaneSnapshot},
};

/// Typed async IPC client connected to the `oms-daemon` of the current user.
pub struct DaemonClient {
    stream: LocalStream,
}

impl DaemonClient {
    /// Connect to a running `oms-daemon` listening at `socket_path`. Fails if another user runs it.
    pub async fn connect(socket_path: impl AsRef<Path>) -> Result<Self, DaemonError> {
        let stream = LocalStream::connect(socket_path.as_ref())
            .await
            .map_err(|error| {
                DaemonError::Io(format!(
                    "failed to connect to daemon socket `{}`: {error}",
                    socket_path.as_ref().display()
                ))
            })?;
        Ok(Self { stream })
    }

    /// Send a raw [`DaemonRequest`] and return both the raw wire payload bytes and decoded response.
    pub async fn call_raw(
        &mut self,
        req: &DaemonRequest,
    ) -> Result<(Vec<u8>, DaemonResponse), DaemonError> {
        let encoded = encode_json_frame(req)?;
        write_ipc_frame(&mut self.stream, &encoded).await?;
        let raw_resp = read_ipc_frame(&mut self.stream)
            .await?
            .ok_or_else(|| DaemonError::Io("daemon closed connection unexpectedly".to_owned()))?;
        let decoded: DaemonResponse = decode_json_frame(&raw_resp)?;
        Ok((raw_resp, decoded))
    }

    async fn call(&mut self, req: &DaemonRequest) -> Result<DaemonResponse, DaemonError> {
        let (_, resp) = self.call_raw(req).await?;
        Ok(resp)
    }

    pub async fn ping(&mut self) -> Result<u32, DaemonError> {
        match self.call(&DaemonRequest::Ping).await? {
            DaemonResponse::Pong { daemon_pid } => Ok(daemon_pid),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to Ping: {other:?}"
            ))),
        }
    }

    pub async fn claim_lease(
        &mut self,
        session_id: SessionId,
        holder: LeaseHolder,
        ttl_ms: u64,
    ) -> Result<SessionLeaseRecord, DaemonError> {
        match self
            .call(&DaemonRequest::LeaseClaim {
                session_id,
                holder,
                ttl_ms,
            })
            .await?
        {
            DaemonResponse::LeaseGranted(rec) => Ok(rec),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to LeaseClaim: {other:?}"
            ))),
        }
    }

    pub async fn heartbeat_lease(
        &mut self,
        session_id: SessionId,
        engine_id: EngineId,
        lease_epoch: LeaseEpoch,
        ttl_ms: u64,
    ) -> Result<SessionLeaseRecord, DaemonError> {
        match self
            .call(&DaemonRequest::LeaseHeartbeat {
                session_id,
                engine_id,
                lease_epoch,
                ttl_ms,
            })
            .await?
        {
            DaemonResponse::LeaseGranted(rec) => Ok(rec),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to LeaseHeartbeat: {other:?}"
            ))),
        }
    }

    pub async fn release_lease(
        &mut self,
        session_id: SessionId,
        engine_id: EngineId,
        lease_epoch: LeaseEpoch,
    ) -> Result<(), DaemonError> {
        match self
            .call(&DaemonRequest::LeaseRelease {
                session_id,
                engine_id,
                lease_epoch,
            })
            .await?
        {
            DaemonResponse::LeaseReleased { .. } => Ok(()),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to LeaseRelease: {other:?}"
            ))),
        }
    }

    pub async fn takeover_lease(
        &mut self,
        session_id: SessionId,
        new_holder: LeaseHolder,
        ttl_ms: u64,
        reason: impl Into<String>,
    ) -> Result<SessionLeaseRecord, DaemonError> {
        match self
            .call(&DaemonRequest::LeaseTakeover {
                session_id,
                new_holder,
                ttl_ms,
                reason: reason.into(),
            })
            .await?
        {
            DaemonResponse::LeaseGranted(rec) => Ok(rec),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to LeaseTakeover: {other:?}"
            ))),
        }
    }

    pub async fn freeze_session(
        &mut self,
        session_id: SessionId,
        tx_id: impl Into<String>,
    ) -> Result<MoveState, DaemonError> {
        match self
            .call(&DaemonRequest::LeaseFreeze {
                session_id,
                tx_id: tx_id.into(),
            })
            .await?
        {
            DaemonResponse::MoveStateUpdated { move_state, .. } => Ok(move_state),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to LeaseFreeze: {other:?}"
            ))),
        }
    }

    pub async fn thaw_session(
        &mut self,
        session_id: SessionId,
        tx_id: impl Into<String>,
    ) -> Result<MoveState, DaemonError> {
        match self
            .call(&DaemonRequest::LeaseThaw {
                session_id,
                tx_id: tx_id.into(),
            })
            .await?
        {
            DaemonResponse::MoveStateUpdated { move_state, .. } => Ok(move_state),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to LeaseThaw: {other:?}"
            ))),
        }
    }

    pub async fn inspect_lease(
        &mut self,
        session_id: SessionId,
    ) -> Result<Option<SessionLeaseRecord>, DaemonError> {
        match self
            .call(&DaemonRequest::LeaseInspect { session_id })
            .await?
        {
            DaemonResponse::LeaseInspected { record } => Ok(record),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to LeaseInspect: {other:?}"
            ))),
        }
    }

    pub async fn validate_mutation(
        &mut self,
        session_id: SessionId,
        engine_id: EngineId,
        lease_epoch: LeaseEpoch,
    ) -> Result<LeaseEpoch, DaemonError> {
        match self
            .call(&DaemonRequest::LeaseValidateMutation {
                session_id,
                engine_id,
                lease_epoch,
            })
            .await?
        {
            DaemonResponse::MutationAdmitted { lease_epoch, .. } => Ok(lease_epoch),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to LeaseValidateMutation: {other:?}"
            ))),
        }
    }

    pub async fn begin_self_upgrade(&mut self) -> Result<(), DaemonError> {
        match self.call(&DaemonRequest::BeginSelfUpgrade).await? {
            DaemonResponse::SelfUpgradeAllowed => Ok(()),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to BeginSelfUpgrade: {other:?}"
            ))),
        }
    }

    pub async fn acquire_slot(
        &mut self,
        lane_key: impl Into<String>,
        max_concurrency: usize,
    ) -> Result<SlotGrant, DaemonError> {
        match self
            .call(&DaemonRequest::SlotAcquire {
                lane_key: lane_key.into(),
                max_concurrency,
            })
            .await?
        {
            DaemonResponse::SlotGranted(grant) => Ok(grant),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to SlotAcquire: {other:?}"
            ))),
        }
    }

    pub async fn release_slot(&mut self, lease_id: u64) -> Result<(), DaemonError> {
        match self.call(&DaemonRequest::SlotRelease { lease_id }).await? {
            DaemonResponse::SlotReleased { .. } => Ok(()),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to SlotRelease: {other:?}"
            ))),
        }
    }

    pub async fn slot_status(
        &mut self,
        lane_key: impl Into<String>,
    ) -> Result<SlotLaneSnapshot, DaemonError> {
        match self
            .call(&DaemonRequest::SlotStatus {
                lane_key: lane_key.into(),
            })
            .await?
        {
            DaemonResponse::SlotLaneStatus(snap) => Ok(snap),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to SlotStatus: {other:?}"
            ))),
        }
    }

    pub async fn upsert_credential(
        &mut self,
        record: StoredCredentialInput,
    ) -> Result<u64, DaemonError> {
        match self
            .call(&DaemonRequest::AuthUpsertCredential { record })
            .await?
        {
            DaemonResponse::AuthUpdated { etag } => Ok(etag),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to AuthUpsertCredential: {other:?}"
            ))),
        }
    }

    pub async fn auth_snapshot(
        &mut self,
        if_none_match_etag: Option<u64>,
    ) -> Result<AuthSnapshotResponse, DaemonError> {
        let (_, resp) = self
            .auth_snapshot_with_wire_bytes(if_none_match_etag)
            .await?;
        Ok(resp)
    }

    /// Fetch an auth snapshot AND return the exact raw serialized JSON wire bytes for redaction auditing.
    pub async fn auth_snapshot_with_wire_bytes(
        &mut self,
        if_none_match_etag: Option<u64>,
    ) -> Result<(Vec<u8>, AuthSnapshotResponse), DaemonError> {
        let (raw, resp) = self
            .call_raw(&DaemonRequest::AuthSnapshot { if_none_match_etag })
            .await?;
        match resp {
            DaemonResponse::AuthSnapshot(snap) => Ok((raw, snap)),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to AuthSnapshot: {other:?}"
            ))),
        }
    }

    pub async fn block_account(
        &mut self,
        credential_id: impl Into<String>,
        cooldown_ms: u64,
        reason: impl Into<String>,
    ) -> Result<u64, DaemonError> {
        match self
            .call(&DaemonRequest::AuthBlockAccount {
                credential_id: credential_id.into(),
                cooldown_ms,
                reason: reason.into(),
            })
            .await?
        {
            DaemonResponse::AuthUpdated { etag } => Ok(etag),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to AuthBlockAccount: {other:?}"
            ))),
        }
    }

    pub async fn request_refresh(
        &mut self,
        credential_id: impl Into<String>,
    ) -> Result<RedactedCredentialEntry, DaemonError> {
        match self
            .call(&DaemonRequest::AuthRequestRefresh {
                credential_id: credential_id.into(),
            })
            .await?
        {
            DaemonResponse::AuthRefreshed(entry) => Ok(entry),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to AuthRequestRefresh: {other:?}"
            ))),
        }
    }
}
