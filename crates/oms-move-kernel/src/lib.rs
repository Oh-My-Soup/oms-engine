#![forbid(unsafe_code)]

pub mod proof;
pub mod protocol;
pub mod types;

pub use protocol::{
    CoordinatorDecision, DestNodeState, Move2pcMachine, SourceNodeState, init_move,
    validate_fenced_write_on_node,
};
#[cfg(verus_only)]
pub use protocol::fenced_write_admitted_spec;
pub use types::{
    LeaseEpoch, MoveKernelError, MoveTxId, NodeId, NodeMoveMode, PayloadDigest256, SessionRev,
    WriterId,
};
