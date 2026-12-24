//! Administration commands shared by `oms` and `oms-next`: signed module stores, session files and
//! moves, the coordination daemon, and static profile builds.
//!
//! Each binary parses its own command line and prints the returned errors. The functions here do
//! the work and print the result to stdout, as text or as JSON.

#![forbid(unsafe_code)]

pub mod build_commands;
pub mod context_scope;
pub mod daemon_commands;
pub mod gc_commands;
pub mod git_status;
pub mod grant_commands;
mod input_file;
mod installed_module;
pub mod json_output;
pub mod marketplace_commands;
pub mod oci_commands;
pub mod private_file;
pub mod profile_commands;
pub mod project_move_commands;
pub mod ps_commands;
pub mod session_commands;
pub mod session_move_commands;
pub mod session_transfer_commands;
mod signing_keys;
mod store_access;
pub mod store_commands;
pub mod terminal_text;
pub mod tuf_commands;

/// Result of a command. The error is the message to show to the user.
pub type AdminResult<T> = Result<T, String>;
