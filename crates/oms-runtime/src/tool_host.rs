//! Confined RPC tool supervisor, store-verified loader, and runtime tool registry
//! (RFC-0001 §4.2, §4.3, §5.3, Phases 1C & 1E, Scenarios 3, 7, 8, 9, 13, 14).
//!
//! Enforces:
//! - Mandatory fail-closed OS confinement (`oms-confinement`) with zero direct
//!   filesystem paths, `allow_network = false`, and `allow_subprocess = false`.
//! - Strict authorization-domain isolation: confined processes are tagged with
//!   `authorization_domain_id` and are NEVER reused across incompatible domains (`B5`).
//! - Pre-spawn artifact & context-bound grant verification via
//!   `StoreManager::verify_installed_at_epoch`.
//! - The verified grant is the module authority layer: a tool that asks for more is refused at
//!   load, every call is limited to the grant, and a grant that ends stops the module.
//! - Every spawned process gets a fresh `ConnectionEpoch`, and a supervisor task kills its process
//!   tree (`kill_tree()`) when the RPC endpoint closes for any reason.

mod confined_process;
mod late_reply;
mod launch;
mod module_grant;
mod progress;
mod registry;
mod supervision;
mod supervisor;

pub(crate) use confined_process::CallError;
pub use confined_process::ConfinedRpcToolHandle;
pub(crate) use late_reply::{FinishedCall, LateReply, LateReplySender};
pub(crate) use module_grant::GrantedHostCaps;
pub use module_grant::ModuleGrant;
pub(crate) use progress::ProgressPublisher;
pub use registry::{RegisteredTool, ToolBackend, ToolRegistry};
pub use supervisor::{LoadedStoreModule, ToolHost};
