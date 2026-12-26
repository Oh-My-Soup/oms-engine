//! Typed async IPC client (`DaemonClient`) speaking length-prefixed JSON frames to
//! [`crate::server::DaemonServer`].

use std::{path::Path, time::Duration};

use oms_contracts::{EngineId, LeaseEpoch, SessionId};
use oms_platform_ipc::LocalStream;
use tokio::time::timeout;

use crate::{
    auth_broker::{AuthSnapshotResponse, RedactedCredentialEntry, StoredCredentialInput},
    coordination::{MutexLeaseRecord, TranscriptIndexEntry},
    error::DaemonError,
    leases::{
        LeaseHolder, MoveState, SessionLeaseKey, SessionLeaseProbeReport, SessionLeaseRecord,
    },
    proc_supervisor::ProcUnitSnapshot,
    protocol::{
        DaemonRequest, DaemonResponse, decode_json_frame, encode_json_frame, read_ipc_frame,
        write_ipc_frame,
    },
    slots::{SlotGrant, SlotLaneSnapshot},
    worker_host::{WorkerDescriptor, WorkerHealth, WorkerResponse},
};

/// Longest wait for the answer to a request that the daemon answers at once.
const ANSWER_DEADLINE: Duration = Duration::from_secs(30);

/// Typed async IPC client connected to the `oms-daemon` of the current user.
///
/// A request that failed on the way, or whose future was dropped, leaves its answer in the
/// connection. Every later request then fails, because it would read that answer as its own.
/// Connect again in that case.
pub struct DaemonClient {
    stream: LocalStream,
    /// The answer to a request has not been read completely.
    answer_pending: bool,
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
        Ok(Self {
            stream,
            answer_pending: false,
        })
    }

    /// Send a raw [`DaemonRequest`] and return both the raw wire payload bytes and decoded response.
    async fn call_raw(
        &mut self,
        req: &DaemonRequest,
    ) -> Result<(Vec<u8>, DaemonResponse), DaemonError> {
        let encoded = encode_json_frame(req)?;
        if self.answer_pending {
            return Err(DaemonError::Io(
                "an earlier request on this connection has no answer yet; connect again".to_owned(),
            ));
        }
        self.answer_pending = true;
        write_ipc_frame(&mut self.stream, &encoded).await?;
        let answer = read_ipc_frame(&mut self.stream);
        // A slot can take as long as another client needs it.
        let answer = if matches!(req, DaemonRequest::SlotAcquire { .. }) {
            answer.await
        } else {
            timeout(ANSWER_DEADLINE, answer)
                .await
                .unwrap_or_else(|_elapsed| {
                    Err(DaemonError::Io(format!(
                        "the daemon did not answer within {} seconds",
                        ANSWER_DEADLINE.as_secs()
                    )))
                })
        };
        let raw_resp = answer?
            .ok_or_else(|| DaemonError::Io("daemon closed connection unexpectedly".to_owned()))?;
        self.answer_pending = false;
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
        self.claim_lease_for_key(&SessionLeaseKey::unscoped(session_id), holder, ttl_ms)
            .await
    }

    /// Claim an exclusive session lease scoped to `(data_dir, session_id)` so independent
    /// profiles sharing one per-user daemon do not collide on `SessionId(1)`.
    pub async fn acquire_session_lease_for_dir(
        &mut self,
        data_dir: impl AsRef<Path>,
        session_id: SessionId,
        holder: LeaseHolder,
        ttl_ms: u64,
    ) -> Result<SessionLeaseRecord, DaemonError> {
        let key = SessionLeaseKey::for_dir(data_dir, session_id)?;
        self.claim_lease_for_key(&key, holder, ttl_ms).await
    }

    /// Claim an exclusive session lease for a canonical [`SessionLeaseKey`].
    pub async fn claim_lease_for_key(
        &mut self,
        key: &SessionLeaseKey,
        holder: LeaseHolder,
        ttl_ms: u64,
    ) -> Result<SessionLeaseRecord, DaemonError> {
        match self
            .call(&DaemonRequest::LeaseClaim {
                session_id: key.session_id(),
                data_dir: key.data_dir().map(str::to_owned),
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
        self.heartbeat_lease_for_key(
            &SessionLeaseKey::unscoped(session_id),
            engine_id,
            lease_epoch,
            ttl_ms,
        )
        .await
    }

    /// Renew an active session lease for a canonical [`SessionLeaseKey`].
    pub async fn heartbeat_lease_for_key(
        &mut self,
        key: &SessionLeaseKey,
        engine_id: EngineId,
        lease_epoch: LeaseEpoch,
        ttl_ms: u64,
    ) -> Result<SessionLeaseRecord, DaemonError> {
        match self
            .call(&DaemonRequest::LeaseHeartbeat {
                session_id: key.session_id(),
                data_dir: key.data_dir().map(str::to_owned),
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
        self.release_lease_for_key(
            &SessionLeaseKey::unscoped(session_id),
            engine_id,
            lease_epoch,
        )
        .await
    }

    /// Release an active session lease for a canonical [`SessionLeaseKey`].
    pub async fn release_lease_for_key(
        &mut self,
        key: &SessionLeaseKey,
        engine_id: EngineId,
        lease_epoch: LeaseEpoch,
    ) -> Result<(), DaemonError> {
        match self
            .call(&DaemonRequest::LeaseRelease {
                session_id: key.session_id(),
                data_dir: key.data_dir().map(str::to_owned),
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
        self.takeover_lease_for_key(
            &SessionLeaseKey::unscoped(session_id),
            new_holder,
            ttl_ms,
            reason,
        )
        .await
    }

    /// Take over an active session lease for a canonical [`SessionLeaseKey`].
    pub async fn takeover_lease_for_key(
        &mut self,
        key: &SessionLeaseKey,
        new_holder: LeaseHolder,
        ttl_ms: u64,
        reason: impl Into<String>,
    ) -> Result<SessionLeaseRecord, DaemonError> {
        match self
            .call(&DaemonRequest::LeaseTakeover {
                session_id: key.session_id(),
                data_dir: key.data_dir().map(str::to_owned),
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
        self.freeze_session_for_key(&SessionLeaseKey::unscoped(session_id), tx_id)
            .await
    }

    /// Freeze a session lease for 2PC move using a canonical [`SessionLeaseKey`].
    pub async fn freeze_session_for_key(
        &mut self,
        key: &SessionLeaseKey,
        tx_id: impl Into<String>,
    ) -> Result<MoveState, DaemonError> {
        match self
            .call(&DaemonRequest::LeaseFreeze {
                session_id: key.session_id(),
                data_dir: key.data_dir().map(str::to_owned),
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
        self.thaw_session_for_key(&SessionLeaseKey::unscoped(session_id), tx_id)
            .await
    }

    /// Thaw a frozen session lease using a canonical [`SessionLeaseKey`].
    pub async fn thaw_session_for_key(
        &mut self,
        key: &SessionLeaseKey,
        tx_id: impl Into<String>,
    ) -> Result<MoveState, DaemonError> {
        match self
            .call(&DaemonRequest::LeaseThaw {
                session_id: key.session_id(),
                data_dir: key.data_dir().map(str::to_owned),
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
        let (record, _server_now) = self.inspect_lease_with_server_time(session_id).await?;
        Ok(record)
    }

    /// Inspect a session lease for a canonical [`SessionLeaseKey`].
    pub async fn inspect_lease_for_key(
        &mut self,
        key: &SessionLeaseKey,
    ) -> Result<Option<SessionLeaseRecord>, DaemonError> {
        let (record, _server_now) = self.inspect_lease_for_key_with_server_time(key).await?;
        Ok(record)
    }

    /// Inspect a session lease alongside the daemon's authoritative lease-clock timestamp
    /// (`server_now_unix_ms`) so callers evaluate validity in the daemon's exact clock domain.
    pub async fn inspect_lease_with_server_time(
        &mut self,
        session_id: SessionId,
    ) -> Result<(Option<SessionLeaseRecord>, Option<u64>), DaemonError> {
        self.inspect_lease_for_key_with_server_time(&SessionLeaseKey::unscoped(session_id))
            .await
    }

    /// Inspect a scoped session lease alongside the daemon's authoritative lease-clock timestamp.
    pub async fn inspect_lease_for_key_with_server_time(
        &mut self,
        key: &SessionLeaseKey,
    ) -> Result<(Option<SessionLeaseRecord>, Option<u64>), DaemonError> {
        match self
            .call(&DaemonRequest::LeaseInspect {
                session_id: key.session_id(),
                data_dir: key.data_dir().map(str::to_owned),
            })
            .await?
        {
            DaemonResponse::LeaseInspected {
                record,
                server_now_unix_ms,
            } => Ok((record, server_now_unix_ms)),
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
        self.validate_mutation_for_key(
            &SessionLeaseKey::unscoped(session_id),
            engine_id,
            lease_epoch,
        )
        .await
    }

    /// Validate whether `(engine_id, lease_epoch)` may mutate the session identified by `key`.
    pub async fn validate_mutation_for_key(
        &mut self,
        key: &SessionLeaseKey,
        engine_id: EngineId,
        lease_epoch: LeaseEpoch,
    ) -> Result<LeaseEpoch, DaemonError> {
        match self
            .call(&DaemonRequest::LeaseValidateMutation {
                session_id: key.session_id(),
                data_dir: key.data_dir().map(str::to_owned),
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

    pub async fn list_leases(&mut self) -> Result<Vec<SessionLeaseRecord>, DaemonError> {
        let (records, _server_now) = self.list_leases_with_server_time().await?;
        Ok(records)
    }

    /// List all session leases alongside the daemon's authoritative lease-clock timestamp
    /// (`server_now_unix_ms`) so callers evaluate validity in the daemon's exact clock domain.
    pub async fn list_leases_with_server_time(
        &mut self,
    ) -> Result<(Vec<SessionLeaseRecord>, Option<u64>), DaemonError> {
        match self.call(&DaemonRequest::LeaseList).await? {
            DaemonResponse::LeasesListed {
                records,
                server_now_unix_ms,
            } => Ok((records, server_now_unix_ms)),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to LeaseList: {other:?}"
            ))),
        }
    }

    pub async fn list_units(&mut self) -> Result<Vec<ProcUnitSnapshot>, DaemonError> {
        match self.call(&DaemonRequest::ProcList).await? {
            DaemonResponse::ProcUnitsListed { units } => Ok(units),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to ProcList: {other:?}"
            ))),
        }
    }

    pub async fn inspect_unit(
        &mut self,
        unit_id: impl Into<String>,
    ) -> Result<Option<ProcUnitSnapshot>, DaemonError> {
        match self
            .call(&DaemonRequest::ProcInspect {
                unit_id: unit_id.into(),
            })
            .await?
        {
            DaemonResponse::ProcUnitInspected { unit } => Ok(unit),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to ProcInspect: {other:?}"
            ))),
        }
    }

    pub async fn unit_logs(
        &mut self,
        unit_id: impl Into<String>,
        max_lines: usize,
        grep: Option<String>,
    ) -> Result<Vec<String>, DaemonError> {
        match self
            .call(&DaemonRequest::ProcLogs {
                unit_id: unit_id.into(),
                max_lines,
                grep,
            })
            .await?
        {
            DaemonResponse::ProcUnitLogs { lines, .. } => Ok(lines),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to ProcLogs: {other:?}"
            ))),
        }
    }

    pub async fn stop_unit(
        &mut self,
        unit_id: impl Into<String>,
    ) -> Result<ProcUnitSnapshot, DaemonError> {
        match self
            .call(&DaemonRequest::ProcStop {
                unit_id: unit_id.into(),
            })
            .await?
        {
            DaemonResponse::ProcUnitStatus(snapshot) => Ok(snapshot),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to ProcStop: {other:?}"
            ))),
        }
    }

    pub async fn acquire_mutex(
        &mut self,
        name: impl Into<String>,
        holder_id: impl Into<String>,
        ttl_ms: u64,
    ) -> Result<MutexLeaseRecord, DaemonError> {
        match self
            .call(&DaemonRequest::MutexAcquire {
                name: name.into(),
                holder_id: holder_id.into(),
                ttl_ms,
            })
            .await?
        {
            DaemonResponse::MutexGranted(record) => Ok(record),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to MutexAcquire: {other:?}"
            ))),
        }
    }

    pub async fn renew_mutex(
        &mut self,
        name: impl Into<String>,
        holder_id: impl Into<String>,
        lease_epoch: LeaseEpoch,
        ttl_ms: u64,
    ) -> Result<MutexLeaseRecord, DaemonError> {
        match self
            .call(&DaemonRequest::MutexRenew {
                name: name.into(),
                holder_id: holder_id.into(),
                lease_epoch,
                ttl_ms,
            })
            .await?
        {
            DaemonResponse::MutexGranted(record) => Ok(record),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to MutexRenew: {other:?}"
            ))),
        }
    }

    pub async fn release_mutex(
        &mut self,
        name: impl Into<String>,
        holder_id: impl Into<String>,
        lease_epoch: LeaseEpoch,
    ) -> Result<(), DaemonError> {
        match self
            .call(&DaemonRequest::MutexRelease {
                name: name.into(),
                holder_id: holder_id.into(),
                lease_epoch,
            })
            .await?
        {
            DaemonResponse::MutexReleased { .. } => Ok(()),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to MutexRelease: {other:?}"
            ))),
        }
    }

    pub async fn inspect_mutex(
        &mut self,
        name: impl Into<String>,
    ) -> Result<Option<MutexLeaseRecord>, DaemonError> {
        match self
            .call(&DaemonRequest::MutexInspect { name: name.into() })
            .await?
        {
            DaemonResponse::MutexInspected { record } => Ok(record),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to MutexInspect: {other:?}"
            ))),
        }
    }

    pub async fn upsert_transcript(
        &mut self,
        entry: TranscriptIndexEntry,
    ) -> Result<SessionId, DaemonError> {
        match self
            .call(&DaemonRequest::TranscriptUpsert { entry })
            .await?
        {
            DaemonResponse::TranscriptUpdated { session_id } => Ok(session_id),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to TranscriptUpsert: {other:?}"
            ))),
        }
    }

    pub async fn list_transcripts(
        &mut self,
        workspace_root: Option<String>,
        limit: usize,
    ) -> Result<Vec<TranscriptIndexEntry>, DaemonError> {
        match self
            .call(&DaemonRequest::TranscriptList {
                workspace_root,
                limit,
            })
            .await?
        {
            DaemonResponse::TranscriptsListed { entries } => Ok(entries),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to TranscriptList: {other:?}"
            ))),
        }
    }

    pub async fn remove_transcript(&mut self, session_id: SessionId) -> Result<bool, DaemonError> {
        match self
            .call(&DaemonRequest::TranscriptRemove { session_id })
            .await?
        {
            DaemonResponse::TranscriptRemoved { removed, .. } => Ok(removed),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to TranscriptRemove: {other:?}"
            ))),
        }
    }

    pub async fn relocate_transcript_workspace(
        &mut self,
        old_root: impl Into<String>,
        new_root: impl Into<String>,
    ) -> Result<usize, DaemonError> {
        match self
            .call(&DaemonRequest::TranscriptRelocateWorkspace {
                old_root: old_root.into(),
                new_root: new_root.into(),
            })
            .await?
        {
            DaemonResponse::TranscriptWorkspaceRelocated { updated_count } => Ok(updated_count),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to TranscriptRelocateWorkspace: {other:?}"
            ))),
        }
    }

    /// Non-mutating batch probe of ownership leases for `session_ids` under an optional
    /// `data_dir`, evaluated strictly in the daemon's authoritative lease clock without taking or
    /// modifying any lease.
    pub async fn probe_session_leases(
        &mut self,
        data_dir: Option<&Path>,
        session_ids: &[SessionId],
    ) -> Result<SessionLeaseProbeReport, DaemonError> {
        let mut held = Vec::new();
        let mut free = Vec::new();
        let mut unknown = Vec::new();
        let mut evaluated_at_unix_ms = 0u64;

        for &session_id in session_ids {
            let (record, server_now) = match data_dir {
                Some(dir) => {
                    let scoped_key = SessionLeaseKey::for_dir(dir, session_id)?;
                    let (scoped_rec, scoped_now) = self
                        .inspect_lease_for_key_with_server_time(&scoped_key)
                        .await?;
                    if scoped_rec.is_some() {
                        (scoped_rec, scoped_now)
                    } else {
                        self.inspect_lease_with_server_time(session_id).await?
                    }
                }
                None => self.inspect_lease_with_server_time(session_id).await?,
            };
            let Some(now_ms) = server_now else {
                unknown.push(session_id);
                continue;
            };
            evaluated_at_unix_ms = evaluated_at_unix_ms.max(now_ms);
            match record {
                Some(rec) if rec.is_held_and_valid(now_ms) => held.push(session_id),
                Some(rec) if rec.move_state == MoveState::Frozen => unknown.push(session_id),
                Some(_) | None => free.push(session_id),
            }
        }

        Ok(SessionLeaseProbeReport {
            held,
            free,
            unknown,
            evaluated_at_unix_ms,
        })
    }

    /// List all pluggable worker modules registered in the running daemon.
    pub async fn list_workers(&mut self) -> Result<Vec<WorkerDescriptor>, DaemonError> {
        match self.call(&DaemonRequest::WorkerList).await? {
            DaemonResponse::WorkersListed { workers } => Ok(workers),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to WorkerList: {other:?}"
            ))),
        }
    }

    /// Query health for a named pluggable daemon worker module.
    pub async fn worker_health(
        &mut self,
        worker: impl Into<String>,
    ) -> Result<WorkerHealth, DaemonError> {
        match self
            .call(&DaemonRequest::WorkerHealth {
                worker: worker.into(),
            })
            .await?
        {
            DaemonResponse::WorkerHealth(health) => Ok(health),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to WorkerHealth: {other:?}"
            ))),
        }
    }

    /// Dispatch a bounded request to a registered daemon worker module.
    pub async fn dispatch_worker(
        &mut self,
        worker: impl Into<String>,
        op: impl Into<String>,
        payload: serde_json::Value,
    ) -> Result<WorkerResponse, DaemonError> {
        match self
            .call(&DaemonRequest::WorkerDispatch {
                worker: worker.into(),
                worker_op: op.into(),
                payload,
            })
            .await?
        {
            DaemonResponse::WorkerDispatched(response) => Ok(response),
            DaemonResponse::Error { code, message } => Err(DaemonError::from_remote(code, message)),
            other => Err(DaemonError::MalformedFrame(format!(
                "unexpected response to WorkerDispatch: {other:?}"
            ))),
        }
    }
}
