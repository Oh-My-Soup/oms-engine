//! Parses the `--context` option.

use std::path::PathBuf;

use oms_contracts::{BranchId, ExecutionContextScope, SessionId};
use oms_store::project_context_scope;

use crate::AdminResult;

/// Parse a `--context` value. A project scope also returns the project path.
pub fn parse_context_scope(raw: &str) -> AdminResult<(ExecutionContextScope, Option<PathBuf>)> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("user") || trimmed.eq_ignore_ascii_case("user_global") {
        return Ok((ExecutionContextScope::UserGlobal, None));
    }
    if let Some(path_str) = trimmed.strip_prefix("project:") {
        if path_str.trim().is_empty() {
            return Err("invalid --context `project:` (path must not be empty)".to_owned());
        }
        let path = PathBuf::from(path_str);
        let scope = project_context_scope(&path);
        return Ok((scope, Some(path)));
    }
    if let Some(profile_id) = trimmed.strip_prefix("profile:") {
        if profile_id.trim().is_empty() {
            return Err("invalid --context `profile:` (profile_id must not be empty)".to_owned());
        }
        return Ok((
            ExecutionContextScope::Profile {
                profile_id: profile_id.trim().to_owned(),
            },
            None,
        ));
    }
    if let Some(rest) = trimmed.strip_prefix("session:") {
        let Some((sid_str, bid_str)) = rest.split_once(':') else {
            return Err(
                "invalid --context `session:...` (expected `session:<session_id>:<branch_id>`)"
                    .to_owned(),
            );
        };
        let sid: u64 = sid_str
            .parse()
            .map_err(|error| format!("invalid session_id `{sid_str}`: {error}"))?;
        let bid: u64 = bid_str
            .parse()
            .map_err(|error| format!("invalid branch_id `{bid_str}`: {error}"))?;
        if sid == 0 || bid == 0 {
            return Err("session_id and branch_id must be >= 1".to_owned());
        }
        return Ok((
            ExecutionContextScope::Session {
                session_id: SessionId::new(sid),
                branch_id: BranchId::new(bid),
            },
            None,
        ));
    }
    Err(format!(
        "unsupported --context `{raw}` (expected `user`, `project:/path`, `profile:<id>`, or `session:<sid>:<bid>`)"
    ))
}
