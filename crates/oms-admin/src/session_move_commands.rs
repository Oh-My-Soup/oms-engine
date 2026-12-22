//! `session move` and `session recover-move`: move a session between two databases with a
//! two-phase commit.

use std::{
    fmt::{Debug, Display},
    path::Path,
};

use oms_contracts::{EngineId, SessionId};
use oms_move_kernel::{MoveTxId, NodeId};
use oms_storage_sqlite::{
    MoveRecoveryOutcome, SqliteSessionStore, TwoPhaseMoveCoordinator,
    execute_two_phase_session_move, recover_two_phase_session_move,
};
use serde::Serialize;

use crate::{
    AdminResult,
    json_output::{print_json, print_line},
    session_commands::{allocate_engine_id, require_session_id},
};

/// Databases that take part in a session move.
#[derive(Debug)]
pub struct MoveDatabasePaths<'a> {
    pub source_db: &'a Path,
    pub dest_db: &'a Path,
    pub coordinator_db: &'a Path,
}

/// Options of `session move`.
#[derive(Debug)]
pub struct MoveRequest<'a> {
    pub databases: MoveDatabasePaths<'a>,
    pub session_id: u64,
    /// Without it, the next free transaction ID is reserved.
    pub tx_id: Option<u64>,
    pub source_node_id: u64,
    pub dest_node_id: u64,
    /// Engine that gets the lease on the destination. Defaults to a new engine ID of that
    /// database.
    pub new_writer_id: Option<u64>,
    /// Start of the error message when no transaction ID can be reserved.
    pub reserve_error: &'a str,
}

/// Options of `session recover-move`.
#[derive(Debug)]
pub struct RecoverMoveRequest<'a> {
    pub databases: MoveDatabasePaths<'a>,
    pub tx_id: u64,
    /// Engine that gets the lease back on the source after an abort. Defaults to a new engine ID
    /// of that database.
    pub fallback_writer_id: Option<u64>,
}

struct MoveDatabases {
    coordinator: TwoPhaseMoveCoordinator,
    source: SqliteSessionStore,
    dest: SqliteSessionStore,
}

impl MoveDatabases {
    fn open(paths: &MoveDatabasePaths<'_>) -> AdminResult<Self> {
        let coordinator = TwoPhaseMoveCoordinator::open(paths.coordinator_db).map_err(|error| {
            format!(
                "failed to open 2PC coordinator database `{}`: {error}",
                paths.coordinator_db.display()
            )
        })?;
        let source = SqliteSessionStore::open(paths.source_db).map_err(|error| {
            format!(
                "failed to open source session database `{}`: {error}",
                paths.source_db.display()
            )
        })?;
        let dest = SqliteSessionStore::open(paths.dest_db).map_err(|error| {
            format!(
                "failed to open destination session database `{}`: {error}",
                paths.dest_db.display()
            )
        })?;
        Ok(Self {
            coordinator,
            source,
            dest,
        })
    }
}

#[derive(Debug, Serialize)]
struct SessionMoveOutput {
    tx_id: u64,
    session_id: u64,
    source_node_id: u64,
    dest_node_id: u64,
    committed_revision: u64,
    snapshot_digest_hex: String,
    source_final_epoch: u64,
    staged_dest_prepare_epoch: u64,
    dest_active_epoch: u64,
    dest_lease_holder: u64,
    coordinator_decision: String,
    source_move_state: String,
    dest_move_state: String,
}

#[derive(Debug, Serialize)]
struct SessionRecoverMoveOutput {
    tx_id: u64,
    outcome: &'static str,
    session_id: u64,
    revision: u64,
    active_lease_holder: u64,
    active_lease_epoch: u64,
    snapshot_digest_hex: Option<String>,
    source_move_state: String,
    dest_move_state: Option<String>,
}

/// Check the writer ID that the command line option `flag` gives.
fn parse_writer_id(flag: &str, explicit: Option<u64>) -> AdminResult<Option<EngineId>> {
    if explicit == Some(0) {
        return Err(format!("{flag} must be >= 1"));
    }
    Ok(explicit.map(EngineId::new))
}

/// Use the explicit `--tx-id`, or reserve the next free one in the coordinator database, so that
/// two concurrent moves never get the same ID.
fn select_move_tx_id(
    coordinator: &TwoPhaseMoveCoordinator,
    explicit_tx_id: Option<u64>,
    session_id: SessionId,
    source_node_id: NodeId,
    dest_node_id: NodeId,
    reserve_error: &str,
) -> AdminResult<MoveTxId> {
    match explicit_tx_id {
        Some(0) => Err("--tx-id must be >= 1".to_owned()),
        Some(tx_id) => Ok(MoveTxId::new(tx_id)),
        None => coordinator
            .reserve_next_move_tx(session_id, source_node_id, dest_node_id)
            .map_err(|error| format!("{reserve_error}: {error}")),
    }
}

/// Text of a move state, or why it cannot be read.
fn state_text<T: Debug, E: Display>(state: Result<T, E>) -> String {
    match state {
        Ok(state) => format!("{state:?}"),
        Err(error) => format!("unknown ({error})"),
    }
}

/// Move a session from the source database to the destination database.
pub fn move_session(request: &MoveRequest<'_>, json_output: bool) -> AdminResult<()> {
    let session_id = require_session_id(request.session_id)?;
    if request.source_node_id == 0 || request.dest_node_id == 0 {
        return Err("--source-node-id and --dest-node-id must be >= 1".to_owned());
    }
    if request.source_node_id == request.dest_node_id {
        return Err("--source-node-id and --dest-node-id must be distinct".to_owned());
    }
    let explicit_writer_id = parse_writer_id("--new-writer-id", request.new_writer_id)?;

    let databases = MoveDatabases::open(&request.databases)?;
    let new_writer_id = match explicit_writer_id {
        Some(writer_id) => writer_id,
        None => allocate_engine_id(&databases.dest)?,
    };
    let source_node_id = NodeId::new(request.source_node_id);
    let dest_node_id = NodeId::new(request.dest_node_id);
    let tx_id = select_move_tx_id(
        &databases.coordinator,
        request.tx_id,
        session_id,
        source_node_id,
        dest_node_id,
        request.reserve_error,
    )?;

    let report = execute_two_phase_session_move(
        &databases.coordinator,
        &databases.source,
        &databases.dest,
        tx_id,
        session_id,
        source_node_id,
        dest_node_id,
        new_writer_id,
    )
    .map_err(|error| {
        format!(
            "2PC session move failed: {error} (transaction {}; `session recover-move --tx-id {}` ends the move if it had started)",
            tx_id.as_u64(),
            tx_id.as_u64()
        )
    })?;

    let out = SessionMoveOutput {
        tx_id: report.tx_id,
        session_id: report.session_id.as_u64(),
        source_node_id: report.source_node_id,
        dest_node_id: report.dest_node_id,
        committed_revision: report.committed_revision,
        snapshot_digest_hex: report.snapshot_digest_hex,
        source_final_epoch: report.source_final_epoch.as_u64(),
        staged_dest_prepare_epoch: report.staged_dest_prepare_epoch.as_u64(),
        dest_active_epoch: report.dest_active_epoch.as_u64(),
        dest_lease_holder: report.dest_lease_holder.as_u64(),
        coordinator_decision: format!("{:?}", report.coordinator_decision),
        source_move_state: state_text(databases.source.move_state(report.session_id)),
        dest_move_state: state_text(databases.dest.move_state(report.session_id)),
    };

    if json_output {
        print_json(&out)?;
    } else {
        print_line(format_args!("Completed Verus-verified 2PC session move:"))?;
        print_line(format_args!("  tx_id               : {}", out.tx_id))?;
        print_line(format_args!("  session_id          : {}", out.session_id))?;
        print_line(format_args!(
            "  nodes               : {} -> {}",
            out.source_node_id, out.dest_node_id
        ))?;
        print_line(format_args!(
            "  committed_revision  : {}",
            out.committed_revision
        ))?;
        print_line(format_args!(
            "  snapshot_sha256     : {}",
            out.snapshot_digest_hex
        ))?;
        print_line(format_args!(
            "  source_move_state   : {}",
            out.source_move_state
        ))?;
        print_line(format_args!(
            "  dest_move_state     : {}",
            out.dest_move_state
        ))?;
        print_line(format_args!(
            "  dest_lease_holder   : {}",
            out.dest_lease_holder
        ))?;
        print_line(format_args!(
            "  dest_active_epoch   : {}",
            out.dest_active_epoch
        ))?;
    }
    Ok(())
}

/// Finish or abort a session move that was interrupted.
pub fn recover_move(request: &RecoverMoveRequest<'_>, json_output: bool) -> AdminResult<()> {
    if request.tx_id == 0 {
        return Err("--tx-id must be >= 1".to_owned());
    }
    let explicit_writer_id = parse_writer_id("--fallback-writer-id", request.fallback_writer_id)?;

    let databases = MoveDatabases::open(&request.databases)?;
    let fallback_writer_id = match explicit_writer_id {
        Some(writer_id) => writer_id,
        None => allocate_engine_id(&databases.source)?,
    };
    let outcome = recover_two_phase_session_move(
        &databases.coordinator,
        &databases.source,
        &databases.dest,
        MoveTxId::new(request.tx_id),
        fallback_writer_id,
    )
    .map_err(|error| format!("2PC session move recovery failed: {error}"))?;
    let out = recovery_output(&databases, outcome);

    if json_output {
        print_json(&out)?;
    } else {
        print_line(format_args!("Recovered 2PC session move:"))?;
        print_line(format_args!("  tx_id               : {}", out.tx_id))?;
        print_line(format_args!("  outcome             : {}", out.outcome))?;
        print_line(format_args!("  session_id          : {}", out.session_id))?;
        print_line(format_args!("  revision            : {}", out.revision))?;
        print_line(format_args!(
            "  source_move_state   : {}",
            out.source_move_state
        ))?;
        if let Some(ref dms) = out.dest_move_state {
            print_line(format_args!("  dest_move_state     : {dms}"))?;
        }
        print_line(format_args!(
            "  active_lease_holder : {}",
            out.active_lease_holder
        ))?;
        print_line(format_args!(
            "  active_lease_epoch  : {}",
            out.active_lease_epoch
        ))?;
    }
    Ok(())
}

fn recovery_output(
    databases: &MoveDatabases,
    outcome: MoveRecoveryOutcome,
) -> SessionRecoverMoveOutput {
    match outcome {
        MoveRecoveryOutcome::RolledForwardCommit(rep) => SessionRecoverMoveOutput {
            tx_id: rep.tx_id,
            outcome: "rolled_forward_commit",
            session_id: rep.session_id.as_u64(),
            revision: rep.committed_revision,
            active_lease_holder: rep.dest_lease_holder.as_u64(),
            active_lease_epoch: rep.dest_active_epoch.as_u64(),
            snapshot_digest_hex: Some(rep.snapshot_digest_hex),
            source_move_state: state_text(databases.source.move_state(rep.session_id)),
            dest_move_state: Some(state_text(databases.dest.move_state(rep.session_id))),
        },
        MoveRecoveryOutcome::AbortedBackToSource {
            tx_id,
            session_id,
            restored_source_header,
            dest_move_state,
        } => SessionRecoverMoveOutput {
            tx_id,
            outcome: "aborted_back_to_source",
            session_id: session_id.as_u64(),
            revision: restored_source_header.revision,
            active_lease_holder: restored_source_header.lease_holder.as_u64(),
            active_lease_epoch: restored_source_header.lease_epoch.as_u64(),
            snapshot_digest_hex: None,
            source_move_state: state_text(databases.source.move_state(session_id)),
            dest_move_state: dest_move_state.map(|ms| format!("{ms:?}")),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        time::{SystemTime, UNIX_EPOCH},
    };

    use super::*;

    #[test]
    fn move_tx_ids_are_reserved_when_chosen() {
        let coordinator = TwoPhaseMoveCoordinator::open_in_memory().unwrap();
        let reserve = |session_id: u64| {
            select_move_tx_id(
                &coordinator,
                None,
                SessionId::new(session_id),
                NodeId::new(1),
                NodeId::new(2),
                "reserve failed",
            )
            .unwrap()
            .as_u64()
        };
        let first = reserve(10);
        let second = reserve(11);
        assert_ne!(first, second, "two moves must not share a transaction ID");
    }

    #[test]
    fn an_unreadable_move_state_is_not_reported_as_the_expected_one() {
        assert_eq!(state_text::<_, String>(Ok(1)), "1");
        let unreadable = state_text::<u8, _>(Err("database is locked"));
        assert_eq!(unreadable, "unknown (database is locked)");
    }

    #[test]
    fn a_failed_move_names_the_transaction_to_recover() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("oms-admin-move-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let request = MoveRequest {
            databases: MoveDatabasePaths {
                source_db: &dir.join("source.sqlite"),
                dest_db: &dir.join("dest.sqlite"),
                coordinator_db: &dir.join("coordinator.sqlite"),
            },
            session_id: 1,
            tx_id: None,
            source_node_id: 1,
            dest_node_id: 2,
            new_writer_id: None,
            reserve_error: "reserve failed",
        };
        let error = move_session(&request, true).unwrap_err();
        assert!(error.contains("--tx-id 1"), "{error}");
        fs::remove_dir_all(&dir).unwrap();
    }
}
