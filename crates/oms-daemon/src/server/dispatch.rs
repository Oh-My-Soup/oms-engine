//! Per-request IPC dispatch and response framing helpers for [`super::DaemonServer`].

use tokio::sync::watch;

use super::{DaemonServices, SteadyClock, now_unix_ms};
use crate::{
    error::DaemonError,
    leases::SessionLeaseKey,
    protocol::{DaemonRequest, DaemonResponse, encode_json_frame},
    slots::wait_until_true,
};

pub(super) enum DispatchOutcome {
    Reply(DaemonResponse),
    Disconnected,
}

pub(super) fn error_response(error: &DaemonError) -> DaemonResponse {
    DaemonResponse::Error {
        code: error.code(),
        message: error.to_string(),
    }
}

/// Encode a response, or the error that it does not fit into a frame.
#[expect(
    clippy::expect_used,
    reason = "the fallback holds only an error code and a short encoding error, far below MAX_IPC_FRAME"
)]
pub(super) fn encode_response(response: &DaemonResponse) -> Vec<u8> {
    encode_json_frame(response).unwrap_or_else(|error| {
        encode_json_frame(&error_response(&error)).expect("small error frame always encodes")
    })
}

pub(super) async fn dispatch_request(
    req: DaemonRequest,
    conn_id: u64,
    services: &DaemonServices,
    shutdown_rx: &mut watch::Receiver<bool>,
    disconnect_rx: &watch::Receiver<bool>,
    clock: &SteadyClock,
) -> DispatchOutcome {
    let now = clock.now_unix_ms();
    let res: Result<DaemonResponse, DaemonError> = match req {
        DaemonRequest::Ping => Ok(DaemonResponse::Pong {
            daemon_pid: std::process::id(),
        }),
        DaemonRequest::LeaseClaim {
            session_id,
            data_dir,
            holder,
            ttl_ms,
        } => SessionLeaseKey::from_parts(data_dir.as_deref(), session_id)
            .and_then(|key| services.leases.claim_for_key(&key, holder, ttl_ms, now))
            .map(DaemonResponse::LeaseGranted),
        DaemonRequest::LeaseHeartbeat {
            session_id,
            data_dir,
            engine_id,
            lease_epoch,
            ttl_ms,
        } => SessionLeaseKey::from_parts(data_dir.as_deref(), session_id)
            .and_then(|key| {
                services
                    .leases
                    .heartbeat_for_key(&key, engine_id, lease_epoch, ttl_ms, now)
            })
            .map(DaemonResponse::LeaseGranted),
        DaemonRequest::LeaseRelease {
            session_id,
            data_dir,
            engine_id,
            lease_epoch,
        } => SessionLeaseKey::from_parts(data_dir.as_deref(), session_id)
            .and_then(|key| {
                services
                    .leases
                    .release_for_key(&key, engine_id, lease_epoch, now)
            })
            .map(|()| DaemonResponse::LeaseReleased { session_id }),
        DaemonRequest::LeaseTakeover {
            session_id,
            data_dir,
            new_holder,
            ttl_ms,
            reason: _,
        } => SessionLeaseKey::from_parts(data_dir.as_deref(), session_id)
            .and_then(|key| {
                services
                    .leases
                    .takeover_for_key(&key, new_holder, ttl_ms, now)
            })
            .map(DaemonResponse::LeaseGranted),
        DaemonRequest::LeaseFreeze {
            session_id,
            data_dir,
            tx_id,
        } => SessionLeaseKey::from_parts(data_dir.as_deref(), session_id)
            .and_then(|key| services.leases.freeze_for_key(&key, tx_id))
            .map(|move_state| DaemonResponse::MoveStateUpdated {
                session_id,
                move_state,
            }),
        DaemonRequest::LeaseThaw {
            session_id,
            data_dir,
            tx_id,
        } => SessionLeaseKey::from_parts(data_dir.as_deref(), session_id)
            .and_then(|key| services.leases.thaw_for_key(&key, &tx_id))
            .map(|move_state| DaemonResponse::MoveStateUpdated {
                session_id,
                move_state,
            }),
        DaemonRequest::LeaseInspect {
            session_id,
            data_dir,
        } => SessionLeaseKey::from_parts(data_dir.as_deref(), session_id).map(|key| {
            DaemonResponse::LeaseInspected {
                record: services.leases.inspect_for_key(&key),
                server_now_unix_ms: Some(now),
            }
        }),
        DaemonRequest::LeaseValidateMutation {
            session_id,
            data_dir,
            engine_id,
            lease_epoch,
        } => SessionLeaseKey::from_parts(data_dir.as_deref(), session_id)
            .and_then(|key| {
                services
                    .leases
                    .validate_mutation_for_key(&key, engine_id, lease_epoch, now)
            })
            .map(|epoch| DaemonResponse::MutationAdmitted {
                session_id,
                lease_epoch: epoch,
            }),
        DaemonRequest::BeginSelfUpgrade => services
            .leases
            .check_self_upgrade_allowed()
            .map(|()| DaemonResponse::SelfUpgradeAllowed),
        DaemonRequest::SlotAcquire {
            lane_key,
            max_concurrency,
        } => {
            tokio::select! {
                biased;
                () = wait_until_true(shutdown_rx) => {
                    Err(DaemonError::Io("daemon shutting down".to_owned()))
                }
                grant = services.slots.acquire_slot_cancellable(
                    &lane_key,
                    conn_id,
                    max_concurrency,
                    disconnect_rx.clone(),
                ) => grant.map(DaemonResponse::SlotGranted),
            }
        }
        DaemonRequest::SlotRelease { lease_id } => services
            .slots
            .release(lease_id, conn_id)
            .map(|()| DaemonResponse::SlotReleased { lease_id }),
        DaemonRequest::SlotStatus { lane_key } => services
            .slots
            .lane_status(&lane_key)
            .map(DaemonResponse::SlotLaneStatus),
        DaemonRequest::AuthUpsertCredential { record } => services
            .auth_broker
            .upsert_credential(record)
            .await
            .map(|etag| DaemonResponse::AuthUpdated { etag }),
        DaemonRequest::AuthSnapshot { if_none_match_etag } => {
            let snap = services
                .auth_broker
                .snapshot(if_none_match_etag, now_unix_ms())
                .await;
            Ok(DaemonResponse::AuthSnapshot(snap))
        }
        DaemonRequest::AuthBlockAccount {
            credential_id,
            cooldown_ms,
            reason,
        } => services
            .auth_broker
            .block_account(&credential_id, cooldown_ms, reason, now_unix_ms())
            .await
            .map(|etag| DaemonResponse::AuthUpdated { etag }),
        DaemonRequest::AuthRequestRefresh { credential_id } => services
            .auth_broker
            .request_refresh(&credential_id, now_unix_ms())
            .await
            .map(DaemonResponse::AuthRefreshed),
        DaemonRequest::LeaseList => Ok(DaemonResponse::LeasesListed {
            records: services.leases.list_leases(),
            server_now_unix_ms: Some(now),
        }),
        DaemonRequest::ProcList => Ok(DaemonResponse::ProcUnitsListed {
            units: services.proc_units.list_units(),
        }),
        DaemonRequest::ProcInspect { unit_id } => Ok(DaemonResponse::ProcUnitInspected {
            unit: services.proc_units.inspect_unit(&unit_id),
        }),
        DaemonRequest::ProcLogs {
            unit_id,
            max_lines,
            grep,
        } => services
            .proc_units
            .unit_logs(&unit_id, max_lines, grep.as_deref())
            .map(|lines| DaemonResponse::ProcUnitLogs { unit_id, lines }),
        DaemonRequest::ProcStop { unit_id } => services
            .proc_units
            .stop_unit(&unit_id)
            .await
            .map(DaemonResponse::ProcUnitStatus),
        DaemonRequest::MutexAcquire {
            name,
            holder_id,
            ttl_ms,
        } => services
            .mutexes
            .acquire(&name, &holder_id, ttl_ms, now)
            .map(DaemonResponse::MutexGranted),
        DaemonRequest::MutexRenew {
            name,
            holder_id,
            lease_epoch,
            ttl_ms,
        } => services
            .mutexes
            .renew(&name, &holder_id, lease_epoch, ttl_ms, now)
            .map(DaemonResponse::MutexGranted),
        DaemonRequest::MutexRelease {
            name,
            holder_id,
            lease_epoch,
        } => services
            .mutexes
            .release(&name, &holder_id, lease_epoch, now)
            .map(|()| DaemonResponse::MutexReleased { name }),
        DaemonRequest::MutexInspect { name } => Ok(DaemonResponse::MutexInspected {
            record: services.mutexes.inspect(&name),
        }),
        DaemonRequest::TranscriptUpsert { entry } => {
            let session_id = entry.session_id;
            services
                .transcripts
                .upsert(entry)
                .map(|()| DaemonResponse::TranscriptUpdated { session_id })
        }
        DaemonRequest::TranscriptList {
            workspace_root,
            limit,
        } => Ok(DaemonResponse::TranscriptsListed {
            entries: services.transcripts.list(workspace_root.as_deref(), limit),
        }),
        DaemonRequest::TranscriptRemove { session_id } => services
            .transcripts
            .remove(session_id)
            .map(|removed| DaemonResponse::TranscriptRemoved {
                session_id,
                removed,
            }),
        DaemonRequest::TranscriptRelocateWorkspace { old_root, new_root } => services
            .transcripts
            .relocate_workspace(&old_root, &new_root)
            .map(|updated_count| DaemonResponse::TranscriptWorkspaceRelocated { updated_count }),
        DaemonRequest::WorkerList => Ok(DaemonResponse::WorkersListed {
            workers: services.workers.list_workers(),
        }),
        DaemonRequest::WorkerHealth { worker } => services
            .workers
            .health(&worker)
            .await
            .map(DaemonResponse::WorkerHealth)
            .map_err(DaemonError::from),
        DaemonRequest::WorkerDispatch {
            worker,
            worker_op,
            payload,
        } => services
            .workers
            .dispatch(&worker, &worker_op, payload)
            .await
            .map(DaemonResponse::WorkerDispatched)
            .map_err(DaemonError::from),
    };

    match res {
        Ok(resp) => DispatchOutcome::Reply(resp),
        Err(DaemonError::Disconnected) => DispatchOutcome::Disconnected,
        Err(err) => DispatchOutcome::Reply(error_response(&err)),
    }
}
