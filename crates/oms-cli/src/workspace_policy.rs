//! Which directories `oms run` and `oms tui` give to tools.

use std::{fs, path::Path};

use oms_contracts::{ExecutionContextScope, ResourceHandleId};
use oms_store::project_context_scope;

use crate::CliResult;

/// Whether `path` is `dir` or below it, with symlinks resolved.
pub(crate) fn is_inside(path: &Path, dir: &Path) -> bool {
    let real_path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let real_dir = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    real_path.starts_with(real_dir)
}

/// Refuse a workspace that would let tools read the home directory, which holds provider keys.
pub(crate) fn reject_workspace_with_home(workspace: &Path, home: Option<&Path>) -> CliResult<()> {
    let Some(home) = home else {
        return Ok(());
    };
    let workspace_canon = fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    let home_canon = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    if home_canon.starts_with(&workspace_canon) {
        return Err(format!(
            "--workspace `{}` is or contains the home directory `{}`, so tools could read OMS credentials; choose a project directory",
            workspace.display(),
            home.display()
        ));
    }
    Ok(())
}

/// Tells the model how to name the workspace in the arguments of filesystem tools.
pub(crate) fn workspace_instructions(root_handle: &ResourceHandleId) -> String {
    format!(
        "You are OMS v2, a formally verified modular Rust coding assistant. Authorized workspace filesystem root_handle is \"{root_handle}\"; pass root_handle: \"{root_handle}\" when invoking filesystem tools such as read_file or list_dir."
    )
}

pub(crate) fn resolve_tui_workspace_policy(
    workspace: &Path,
    data_dir: &Path,
    explicit_data_dir: bool,
    running_in_home: bool,
    data_dir_inside_workspace: bool,
) -> CliResult<(ExecutionContextScope, bool)> {
    if explicit_data_dir && data_dir_inside_workspace {
        return Err(format!(
            "unsafe --data-dir `{}` resides inside workspace `{}`; choose a data directory outside the workspace",
            data_dir.display(),
            workspace.display()
        ));
    }
    if running_in_home {
        // Bare `oms` launched from $HOME runs cleanly in UserGlobal scope WITHOUT registering
        // `$HOME` as an unrestricted BrokeredRoot (protecting grants.sqlite and ~/.oms/agent/models.yml).
        return Ok((ExecutionContextScope::UserGlobal, false));
    }
    if data_dir_inside_workspace {
        return Err(format!(
            "OMS data directory `{}` resides inside workspace `{}`; pass --data-dir outside the workspace or launch `oms` inside a project directory",
            data_dir.display(),
            workspace.display()
        ));
    }
    Ok((project_context_scope(workspace), true))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_workspace_may_be_inside_home_but_not_contain_it() {
        let home = Path::new("/nonexistent/home/user");
        assert!(reject_workspace_with_home(home, Some(home)).is_err());
        assert!(reject_workspace_with_home(Path::new("/nonexistent/home"), Some(home)).is_err());
        assert!(reject_workspace_with_home(&home.join("project"), Some(home)).is_ok());
        assert!(
            reject_workspace_with_home(Path::new("/nonexistent/home/user2"), Some(home)).is_ok()
        );
        assert!(reject_workspace_with_home(home, None).is_ok());
    }

    #[test]
    fn tui_workspace_policy_protects_home_and_rejects_data_dir_inside_workspace() {
        let ws = Path::new("/tmp/proj");
        let data_inside = Path::new("/tmp/proj/data");
        let data_outside = Path::new("/tmp/oms-data");

        // Explicit --data-dir inside workspace MUST fail closed even in $HOME.
        assert!(resolve_tui_workspace_policy(ws, data_inside, true, false, true).is_err());
        assert!(resolve_tui_workspace_policy(ws, data_inside, true, true, true).is_err());

        // Non-home workspace containing default data_dir MUST fail closed (no silent UserGlobal widening).
        assert!(resolve_tui_workspace_policy(ws, data_inside, false, false, true).is_err());

        // Bare `oms` launched from $HOME with default data_dir launches cleanly with expose_workspace_root = false!
        let (home_scope, expose_home) =
            resolve_tui_workspace_policy(ws, data_inside, false, true, true)
                .expect("bare oms in $HOME must launch cleanly");
        assert_eq!(home_scope, ExecutionContextScope::UserGlobal);
        assert!(
            !expose_home,
            "$HOME must NEVER be registered as an unrestricted BrokeredRoot"
        );

        // Normal project workspace with external data_dir gets project scope + BrokeredRoot!
        let (proj_scope, expose_proj) =
            resolve_tui_workspace_policy(ws, data_outside, false, false, false)
                .expect("normal project workspace must succeed");
        assert!(matches!(proj_scope, ExecutionContextScope::Project { .. }));
        assert!(expose_proj);
    }
}
