//! The git branch of a workspace, and whether it has changes.
//!
//! The user can have the workspace from a stranger, together with its `.git` directory, and this
//! runs at start without approval. So git must not run a program that the repository names, and
//! it does not get the environment, which can hold API keys.

use std::{
    env,
    path::Path,
    process::{Output, Stdio},
    time::Duration,
};

use tokio::{process::Command, time::timeout};

/// Longest wait for one git command.
const GIT_COMMAND_TIMEOUT: Duration = Duration::from_millis(400);

/// What git needs to find its programs and the config of the user.
const PASSED_ENV: [&str; 5] = [
    "HOME",
    "PATH",
    "SYSTEMROOT",
    "USERPROFILE",
    "XDG_CONFIG_HOME",
];

/// Settings that win over the config of the repository.
const SAFE_SETTINGS: [&str; 4] = [
    "-c",
    "core.fsmonitor=false",
    "-c",
    if cfg!(windows) {
        // No file or directory can have this name. Another user could create `C:\dev`.
        "core.hooksPath=?:/none"
    } else {
        "core.hooksPath=/dev/null"
    },
];

/// Keep git away from the console of a terminal interface.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Run git in `workspace`, or return `None` if it does not start or takes longer than
/// [`GIT_COMMAND_TIMEOUT`].
async fn run_git(workspace: &Path, args: &[&str]) -> Option<Output> {
    let mut command = Command::new("git");
    #[cfg(windows)]
    command.creation_flags(CREATE_NO_WINDOW);
    command.env_clear();
    for name in PASSED_ENV {
        if let Some(value) = env::var_os(name) {
            command.env(name, value);
        }
    }
    // `-C` rather than `current_dir`: spawning waits for the child to change directory, which
    // can block on a stalled mount before the timeout starts.
    let output = command
        // Do not write the index, which would also run a hook.
        .env("GIT_OPTIONAL_LOCKS", "0")
        // Do not fetch missing objects. The repository chooses the program for that.
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_ALLOW_PROTOCOL", "none")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(SAFE_SETTINGS)
        .arg("-C")
        .arg(workspace)
        .args(args)
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output();
    timeout(GIT_COMMAND_TIMEOUT, output).await.ok()?.ok()
}

async fn git_stdout(workspace: &Path, args: &[&str]) -> Option<Vec<u8>> {
    run_git(workspace, args)
        .await
        .filter(|output| output.status.success())
        .map(|output| output.stdout)
}

/// Whether the config of the repository itself names no filter program. Git runs such a filter on
/// changed files, and there is no setting that turns all filters off.
async fn has_no_own_filters(workspace: &Path) -> bool {
    let args = [
        "config",
        "--includes",
        "--show-scope",
        "--null",
        "--name-only",
        "--get-regexp",
        r"^filter\.",
    ];
    let Some(output) = run_git(workspace, &args).await else {
        return false;
    };
    match output.status.code() {
        // Pairs of a scope and a name.
        Some(0) => output
            .stdout
            .split(|byte| *byte == 0)
            .step_by(2)
            .all(|scope| matches!(scope, b"" | b"global" | b"system")),
        // No name matches.
        Some(1) => true,
        _ => false,
    }
}

/// Detect current git branch and dirty state in `workspace` (best-effort).
///
/// Each git command is stopped after 400 ms. A slow repository then reports no branch, or a
/// branch that is not marked dirty. Submodules are not checked, and a repository with its own
/// filter programs is never marked dirty, because git would run programs that they name.
pub async fn detect_git_status(workspace: &Path) -> (Option<String>, bool) {
    let branch = git_stdout(workspace, &["rev-parse", "--abbrev-ref", "HEAD"])
        .await
        .and_then(|stdout| String::from_utf8(stdout).ok())
        .map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty() && name != "HEAD");

    let dirty = branch.is_some()
        && has_no_own_filters(workspace).await
        && git_stdout(
            workspace,
            &[
                "status",
                "--porcelain",
                "--untracked-files=no",
                "--ignore-submodules=all",
            ],
        )
        .await
        .is_some_and(|stdout| !stdout.is_empty());

    (branch, dirty)
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::PathBuf,
        process::Command as StdCommand,
        time::{SystemTime, UNIX_EPOCH},
    };

    use super::*;

    /// Set in the child process of a test that needs its own environment.
    #[cfg(unix)]
    const PROBE_ENV: &str = "OMS_ADMIN_TEST_GIT_PROBE";

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = env::temp_dir().join(format!(
            "oms-admin-git-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_script(path: &Path, text: &str) {
        fs::write(path, text).unwrap();
        // Git for Windows runs a script because of its first line.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    fn status_of(workspace: &Path) -> (Option<String>, bool) {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(detect_git_status(workspace))
    }

    /// Try again on a busy machine, where git can take longer than its limit.
    fn assert_status(workspace: &Path, dirty: bool) {
        let expected = (Some("topic".to_owned()), dirty);
        let mut status = status_of(workspace);
        for _ in 0..20 {
            if status == expected {
                break;
            }
            status = status_of(workspace);
        }
        assert_eq!(status, expected);
    }

    /// Run `test` again in a child process that finds the fake `git` in `dir` first, because
    /// `PATH` applies to the whole process. Windows only finds `git.exe`, not a script.
    #[cfg(unix)]
    fn run_with_fake_git(test: &str, dir: &Path) {
        let old_path = env::var_os("PATH").unwrap_or_default();
        let path =
            env::join_paths(std::iter::once(dir.to_path_buf()).chain(env::split_paths(&old_path)))
                .unwrap();
        let output = StdCommand::new(env::current_exe().unwrap())
            .arg("--exact")
            .arg(format!("git_status::tests::{test}"))
            .arg("--nocapture")
            .env(PROBE_ENV, "1")
            .env("PATH", path)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "stdout: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[cfg(unix)]
    #[test]
    fn git_status_gives_up_on_a_hanging_git() {
        if env::var_os(PROBE_ENV).is_some() {
            let started = std::time::Instant::now();
            assert_eq!(status_of(&env::temp_dir()), (None, false));
            let elapsed = started.elapsed();
            assert!(
                elapsed >= GIT_COMMAND_TIMEOUT,
                "the fake git did not run: {elapsed:?}"
            );
            assert!(elapsed < Duration::from_secs(10), "waited {elapsed:?}");
            return;
        }

        let dir = temp_dir("hang");
        write_script(&dir.join("git"), "#!/bin/sh\nexec sleep 30\n");
        run_with_fake_git("git_status_gives_up_on_a_hanging_git", &dir);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn git_does_not_get_the_environment() {
        if env::var_os(PROBE_ENV).is_some() {
            assert_eq!(status_of(&env::temp_dir()), (None, false));
            return;
        }

        let dir = temp_dir("env");
        write_script(
            &dir.join("git"),
            "#!/bin/sh\nout=\"$(dirname \"$0\")/env.txt\"\nenv > \"$out.tmp\" && mv \"$out.tmp\" \"$out\"\nexit 1\n",
        );
        // Retry on a busy CI runner where spawning `/bin/sh` + `env` can exceed `GIT_COMMAND_TIMEOUT`.
        let mut passed = None;
        for _ in 0..10 {
            run_with_fake_git("git_does_not_get_the_environment", &dir);
            if let Ok(text) = fs::read_to_string(dir.join("env.txt")) {
                passed = Some(text);
                break;
            }
        }
        let passed = passed.expect("fake git should write env.txt within retry budget");
        assert!(passed.contains("GIT_OPTIONAL_LOCKS=0"), "{passed}");
        assert!(!passed.contains(PROBE_ENV), "{passed}");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A repository on branch `topic` with one committed file.
    fn repository(dir: &Path) {
        for args in [
            &["init", "--quiet"][..],
            &["symbolic-ref", "HEAD", "refs/heads/topic"],
            &["config", "user.name", "test"],
            &["config", "user.email", "test@example.com"],
            &["config", "commit.gpgSign", "false"],
        ] {
            git(dir, args);
        }
        fs::write(dir.join("file.txt"), "one\n").unwrap();
        fs::write(dir.join(".gitattributes"), "*.txt filter=own\n").unwrap();
        git(dir, &["add", "."]);
        git(dir, &["commit", "--quiet", "-m", "first"]);
    }

    fn git(dir: &Path, args: &[&str]) {
        let status = StdCommand::new("git")
            .env(
                "GIT_CONFIG_GLOBAL",
                if cfg!(windows) { "nul" } else { "/dev/null" },
            )
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .arg("-C")
            .arg(dir)
            .args(args)
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?} failed");
    }

    #[test]
    fn branch_and_changes_are_reported() {
        let dir = temp_dir("normal");
        repository(&dir);
        assert_status(&dir, false);
        fs::write(dir.join("file.txt"), "changed\n").unwrap();
        assert_status(&dir, true);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn programs_named_by_the_repository_do_not_run() {
        for (setting, dirty) in [("core.fsmonitor", true), ("filter.own.clean", false)] {
            let dir = temp_dir("hostile");
            repository(&dir);
            let marker = dir.join(".git/ran");
            let script = dir.join(".git/program");
            // Git gives the program to a POSIX shell, also on Windows.
            let shell_path = |path: &Path| path.to_str().unwrap().replace('\\', "/");
            write_script(
                &script,
                &format!("#!/bin/sh\ntouch '{}'\n", shell_path(&marker)),
            );
            git(&dir, &["config", setting, &shell_path(&script)]);
            fs::write(dir.join("file.txt"), "changed\n").unwrap();

            assert_status(&dir, dirty);
            assert!(!marker.exists(), "{setting} ran");
            fs::remove_dir_all(&dir).unwrap();
        }
    }
}
