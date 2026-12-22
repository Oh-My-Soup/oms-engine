//! Confined RPC tool supervisor, store-verified loader, and runtime tool registry
//! (RFC-0001 §4.2, §4.3, §5.3, Phases 1C & 1E, Scenarios 3, 7, 8, 9, 13, 14).
//!
//! Enforces:
//! - Mandatory fail-closed Linux confinement (`oms-confinement`) with zero direct
//!   filesystem paths, `allow_network = false`, and `allow_subprocess = false`.
//! - Strict authorization-domain isolation: confined processes are tagged with
//!   `authorization_domain_id` and are NEVER reused across incompatible domains (`B5`).
//! - Pre-spawn artifact & context-bound grant verification via
//!   `StoreManager::verify_installed_at_epoch`.
//! - Clean shutdown + process-group `kill_tree()` cleanup on teardown or drop.

mod confined_process;
mod registry;
mod supervisor;

pub use confined_process::ConfinedRpcToolHandle;
pub use registry::{RegisteredTool, ToolBackend, ToolRegistry};
pub use supervisor::{LoadedStoreModule, ToolHost};
