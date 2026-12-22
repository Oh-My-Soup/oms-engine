#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::let_underscore_must_use,
    reason = "test code"
)]
#![expect(
    unsafe_code,
    reason = "calls libc pipe, fcntl, getpgrp and kill to check descriptors and processes"
)]

use std::{
    collections::HashMap,
    fs,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::{Path, PathBuf},
    sync::{
        Once,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use oms_confinement::{
    ConfinementError, ConfinementPolicy, ResourceLimits, StdioConfig, kill_process_group,
    probe_confinement_support, spawn_confined, spawn_confined_with_stdio,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

fn probe_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_confinement_probe"))
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "oms-confinement-{prefix}-{}-{nanos}-{n}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

async fn run_probe_output(policy: &ConfinementPolicy, args: &[&str]) -> (String, String) {
    let mut child = spawn_confined_with_stdio(policy, args, StdioConfig::NullStdinPipedOutputs)
        .expect("spawn_confined_with_stdio must succeed");

    let mut stdout_str = String::new();
    let mut stderr_str = String::new();
    if let Some(mut out) = child.take_stdout() {
        out.read_to_string(&mut stdout_str).await.unwrap();
    }
    if let Some(mut err) = child.take_stderr() {
        err.read_to_string(&mut stderr_str).await.unwrap();
    }
    let status = child.wait().await.expect("wait for confined probe");
    assert!(
        status.success(),
        "confinement_probe exited with {status}; stdout={stdout_str:?}; stderr={stderr_str:?}"
    );
    (stdout_str.trim().to_owned(), stderr_str)
}

#[test]
fn host_kernel_supports_mandatory_confinement() {
    let caps = probe_confinement_support().expect("Linux host must support Landlock + seccomp");
    assert!(caps.landlock_abi_version >= 1);
    assert!(caps.seccomp_filter_supported);
}

#[tokio::test]
async fn test_1_reading_authorized_file_succeeds() {
    let allowed = TempDir::new("allowed");
    let ok_file = allowed.path().join("ok.txt");
    fs::write(&ok_file, "hello-from-allowed").unwrap();

    let policy =
        ConfinementPolicy::new(probe_bin(), "domain-test-1").with_read_only_path(allowed.path());

    let (stdout, _stderr) = run_probe_output(&policy, &["read", ok_file.to_str().unwrap()]).await;
    assert_eq!(stdout, "OK:hello-from-allowed");
}

#[tokio::test]
async fn test_2_reading_unauthorized_files_fails_with_eacces() {
    let allowed = TempDir::new("allowed-t2");
    let secret = TempDir::new("secret-t2");
    let secret_file = secret.path().join("secret.txt");
    fs::write(&secret_file, "top-secret-data").unwrap();

    let policy =
        ConfinementPolicy::new(probe_bin(), "domain-test-2").with_read_only_path(allowed.path());

    // Sibling temp file outside allowed_dir -> PermissionDenied (EACCES = 13)
    let (stdout_secret, _) =
        run_probe_output(&policy, &["read", secret_file.to_str().unwrap()]).await;
    assert_eq!(
        stdout_secret,
        format!("ERR:PermissionDenied:{}", libc::EACCES),
        "sibling secret file must be denied by Landlock with EACCES"
    );

    // /etc/hostname -> PermissionDenied (EACCES = 13)
    if Path::new("/etc/hostname").exists() {
        let (stdout_etc, _) = run_probe_output(&policy, &["read", "/etc/hostname"]).await;
        assert_eq!(
            stdout_etc,
            format!("ERR:PermissionDenied:{}", libc::EACCES),
            "/etc/hostname must be denied by Landlock with EACCES"
        );
    }

    // /proc/self/environ and /proc/1/status must also be denied even when /proc/self/status is readable
    let (stdout_environ, _) = run_probe_output(&policy, &["read", "/proc/self/environ"]).await;
    assert_eq!(
        stdout_environ,
        format!("ERR:PermissionDenied:{}", libc::EACCES),
        "/proc/self/environ must be denied by Landlock with EACCES"
    );
}

#[tokio::test]
async fn test_3_creating_or_writing_files_fails_with_eacces() {
    let allowed = TempDir::new("allowed-t3");
    let existing = allowed.path().join("existing.txt");
    fs::write(&existing, "immutable").unwrap();
    let new_in_allowed = allowed.path().join("should_fail.txt");
    let new_in_tmp = std::env::temp_dir().join(format!(
        "oms-confinement-denied-write-{}.txt",
        std::process::id()
    ));

    let policy =
        ConfinementPolicy::new(probe_bin(), "domain-test-3").with_read_only_path(allowed.path());

    // Creating a new file in read-only allowed_dir -> EACCES
    let (stdout_create, _) = run_probe_output(
        &policy,
        &["write", new_in_allowed.to_str().unwrap(), "pwned"],
    )
    .await;
    assert_eq!(
        stdout_create,
        format!("ERR:PermissionDenied:{}", libc::EACCES)
    );
    assert!(!new_in_allowed.exists());

    // Overwriting an existing file in read-only allowed_dir -> EACCES
    let (stdout_overwrite, _) =
        run_probe_output(&policy, &["write", existing.to_str().unwrap(), "mutated"]).await;
    assert_eq!(
        stdout_overwrite,
        format!("ERR:PermissionDenied:{}", libc::EACCES)
    );
    assert_eq!(fs::read_to_string(&existing).unwrap(), "immutable");

    // Creating a file in /tmp -> EACCES
    let (stdout_tmp, _) =
        run_probe_output(&policy, &["write", new_in_tmp.to_str().unwrap(), "pwned"]).await;
    assert_eq!(stdout_tmp, format!("ERR:PermissionDenied:{}", libc::EACCES));
    assert!(!new_in_tmp.exists());
}

#[tokio::test]
async fn test_4_tcp_and_udp_sockets_fail_with_eperm_via_seccomp() {
    let allowed = TempDir::new("allowed-t4");
    let policy =
        ConfinementPolicy::new(probe_bin(), "domain-test-4").with_read_only_path(allowed.path());
    assert!(!policy.allow_network);

    let (stdout_tcp, _) = run_probe_output(&policy, &["tcp-connect", "127.0.0.1:80"]).await;
    assert_eq!(
        stdout_tcp,
        format!("ERR:PermissionDenied:{}", libc::EPERM),
        "TCP socket creation must be denied with EPERM by seccomp"
    );

    let (stdout_udp, _) = run_probe_output(&policy, &["udp-bind", "127.0.0.1:0"]).await;
    assert_eq!(
        stdout_udp,
        format!("ERR:PermissionDenied:{}", libc::EPERM),
        "UDP socket creation must be denied with EPERM by seccomp"
    );

    let unix_sock = allowed.path().join("blocked.sock");
    let (stdout_unix_bind, _) =
        run_probe_output(&policy, &["unix-bind", unix_sock.to_str().unwrap()]).await;
    assert_eq!(
        stdout_unix_bind,
        format!("ERR:PermissionDenied:{}", libc::EPERM),
        "AF_UNIX socket bind must be denied with EPERM by seccomp"
    );

    let (stdout_unix_conn, _) =
        run_probe_output(&policy, &["unix-connect", "/run/dbus/system_bus_socket"]).await;
    assert_eq!(
        stdout_unix_conn,
        format!("ERR:PermissionDenied:{}", libc::EPERM),
        "AF_UNIX socket connect must be denied with EPERM by seccomp"
    );
}

#[tokio::test]
async fn test_5_no_new_privs_seccomp_env_and_fd_hygiene() {
    // Set a secret environment variable once in the parent process (avoids concurrent env mutation).
    static SET_SECRET_ENV: Once = Once::new();

    let allowed = TempDir::new("allowed-t5");

    let secret_key = "SECRET_PARENT_ENV";
    SET_SECRET_ENV.call_once(|| {
        std::env::set_var(secret_key, "super-secret-api-key-value");
    });

    // Open an extra file descriptor WITHOUT O_CLOEXEC to verify FD hygiene strips it across execve.
    let mut pipe_fds = [0i32; 2];
    // SAFETY: `pipe_fds` is a live, writable array of the two `c_int`s that pipe fills in.
    let pipe_ret = unsafe { libc::pipe(pipe_fds.as_mut_ptr()) };
    assert_eq!(pipe_ret, 0);
    // SAFETY: pipe succeeded, so this is a new open descriptor with no other owner.
    let read_fd = unsafe { OwnedFd::from_raw_fd(pipe_fds[0]) };
    // SAFETY: pipe succeeded, so this is a new open descriptor with no other owner.
    let write_fd = unsafe { OwnedFd::from_raw_fd(pipe_fds[1]) };
    let leaked_candidate_fd = read_fd.as_raw_fd();
    // Explicitly confirm O_CLOEXEC is NOT set on leaked_candidate_fd in the parent.
    // SAFETY: `read_fd` keeps the descriptor open and F_GETFD accesses no user memory.
    let flags = unsafe { libc::fcntl(leaked_candidate_fd, libc::F_GETFD) };
    assert_eq!(
        flags & libc::FD_CLOEXEC,
        0,
        "test FD must not have FD_CLOEXEC"
    );

    let policy = ConfinementPolicy::new(probe_bin(), "domain-test-5")
        .with_read_only_path(allowed.path())
        .with_env("ALLOWED_TEST_VAR", "explicitly-permitted");

    let fd_str = leaked_candidate_fd.to_string();
    let (stdout, _) = run_probe_output(&policy, &["inspect-env-fd", secret_key, &fd_str]).await;

    // Keep parent FDs open until after the child completes.
    drop(read_fd);
    drop(write_fd);

    let kv: HashMap<&str, &str> = stdout
        .lines()
        .filter_map(|line| line.split_once('='))
        .collect();

    assert_eq!(kv.get("PROC_STATUS"), Some(&"OK"));
    assert_eq!(
        kv.get("NO_NEW_PRIVS"),
        Some(&"1"),
        "NoNewPrivs must be 1 in /proc/self/status; got {kv:?}"
    );
    assert_eq!(
        kv.get("PRCTL_NO_NEW_PRIVS"),
        Some(&"1"),
        "prctl(PR_GET_NO_NEW_PRIVS) must return 1"
    );
    assert_eq!(
        kv.get("SECCOMP"),
        Some(&"2"),
        "Seccomp mode must be 2 (SECCOMP_MODE_FILTER); got {kv:?}"
    );
    // The kernel also counts inherited filters, so the child has one more than the thread that
    // spawned it. Older kernels do not report the count.
    let own_status = fs::read_to_string("/proc/thread-self/status").expect("read own /proc status");
    let expected_filters = own_status
        .lines()
        .find_map(|line| line.strip_prefix("Seccomp_filters:"))
        .map_or_else(
            || "MISSING".to_owned(),
            |count| {
                let inherited: u32 = count.trim().parse().expect("numeric filter count");
                (inherited + 1).to_string()
            },
        );
    assert_eq!(
        kv.get("SECCOMP_FILTERS").copied(),
        Some(expected_filters.as_str()),
        "confinement must add exactly one seccomp filter; got {kv:?}"
    );
    assert_eq!(
        kv.get("SECRET_ENV"),
        Some(&"ABSENT"),
        "SECRET_PARENT_ENV must NOT be inherited"
    );
    assert_eq!(
        kv.get("ALLOWED_ENV"),
        Some(&"PRESENT:explicitly-permitted"),
        "explicitly allowed env var must be passed through"
    );
    assert_eq!(
        kv.get("EXTRA_FD"),
        Some(&format!("CLOSED:{}", libc::EBADF).as_str()),
        "parent non-CLOEXEC FD must NOT be inherited; got {kv:?}"
    );
    assert_eq!(kv.get("CWD"), Some(&"/"), "default working_dir must be /");
    assert_eq!(
        kv.get("RLIMIT_CORE"),
        Some(&"0:0"),
        "RLIMIT_CORE must be disabled (0:0)"
    );
    assert_eq!(
        kv.get("RLIMIT_NOFILE"),
        Some(&"64:64"),
        "default RLIMIT_NOFILE must be 64:64"
    );
}

#[tokio::test]
async fn test_6_tokio_current_thread_runtime_works_under_confinement() {
    // Zero direct workspace FS access (empty read_only_paths & read_write_paths) —
    // exact mode used by RPC tools relying on the Host Capability Broker!
    let policy = ConfinementPolicy::new(probe_bin(), "domain-test-6-tokio");
    assert_eq!(policy.read_only_paths, [] as [PathBuf; 0]);
    assert_eq!(policy.read_write_paths, [] as [PathBuf; 0]);
    assert!(!policy.allow_network);
    assert!(!policy.allow_subprocess);

    let mut child = spawn_confined(&policy, ["tokio-check"]).expect("spawn tokio-check");
    assert!(child.matches_domain("domain-test-6-tokio"));
    assert!(!child.matches_domain("other-domain"));
    assert!(child.applied_confinement().landlock_abi_version >= 1);
    assert!(child.applied_confinement().seccomp_installed);
    assert!(child.applied_confinement().no_new_privs);

    {
        let stdin = child.stdin().expect("piped stdin");
        stdin
            .write_all(b"rpc-frame-ping\n")
            .await
            .expect("write stdin");
        stdin.flush().await.expect("flush stdin");
    }
    // Close stdin so child sees EOF if needed.
    drop(child.take_stdin());

    let mut out = String::new();
    let mut err = String::new();
    child
        .take_stdout()
        .expect("piped stdout")
        .read_to_string(&mut out)
        .await
        .unwrap();
    child
        .take_stderr()
        .expect("piped stderr")
        .read_to_string(&mut err)
        .await
        .unwrap();

    let status = child.wait().await.expect("wait tokio-check");
    assert!(
        status.success(),
        "tokio-check failed: {status}, stdout={out:?}, stderr={err:?}"
    );
    assert_eq!(out.trim(), "TOKIO_OK:42:rpc-frame-ping");
}

#[tokio::test]
async fn subprocess_spawning_is_blocked_by_seccomp_and_landlock() {
    let policy = ConfinementPolicy::new(probe_bin(), "domain-no-subproc");
    assert!(!policy.allow_subprocess);

    // Direct fork() -> EPERM via seccomp (clone without CLONE_THREAD / fork)
    let (stdout_fork, _) = run_probe_output(&policy, &["fork"]).await;
    assert_eq!(
        stdout_fork,
        format!("ERR:PermissionDenied:{}", libc::EPERM),
        "fork() must fail with EPERM under !allow_subprocess"
    );

    // Command::new("/bin/true") -> PermissionDenied (EPERM from clone/fork or EACCES from Landlock)
    let (stdout_cmd, _) = run_probe_output(&policy, &["spawn-cmd", "/bin/true"]).await;
    assert!(
        stdout_cmd.starts_with("ERR:PermissionDenied:"),
        "spawning /bin/true must fail with PermissionDenied, got {stdout_cmd}"
    );
}

#[tokio::test]
async fn authorized_read_write_path_allows_scoped_writes_only() {
    let rw_dir = TempDir::new("rw-allowed");
    let sibling_dir = TempDir::new("rw-denied-sibling");

    let rw_file = rw_dir.path().join("output.txt");
    let denied_file = sibling_dir.path().join("escape.txt");

    let policy =
        ConfinementPolicy::new(probe_bin(), "domain-rw").with_read_write_path(rw_dir.path());

    let (stdout_ok, _) =
        run_probe_output(&policy, &["write", rw_file.to_str().unwrap(), "authorized"]).await;
    assert_eq!(stdout_ok, "OK");
    assert_eq!(fs::read_to_string(&rw_file).unwrap(), "authorized");

    let (stdout_denied, _) =
        run_probe_output(&policy, &["write", denied_file.to_str().unwrap(), "nope"]).await;
    assert_eq!(
        stdout_denied,
        format!("ERR:PermissionDenied:{}", libc::EACCES)
    );
    assert!(!denied_file.exists());
}

#[tokio::test]
async fn kill_tree_terminates_process_group_and_is_idempotent() {
    let policy =
        ConfinementPolicy::new(probe_bin(), "domain-kill-tree").with_allow_proc_self_status(false);

    let mut child = spawn_confined(&policy, ["sleep-forever"]).expect("spawn sleep-forever");
    let expected_pid =
        i32::try_from(child.id().expect("child pid")).expect("child pid fits in i32");
    let expected_group = child.pgid();
    assert_eq!(expected_pid, expected_group);

    // Verify child started in its own process group distinct from parent's pgid.
    // SAFETY: getpgrp takes no arguments and accesses no user memory.
    let parent_group = unsafe { libc::getpgrp() };
    assert_ne!(expected_group, parent_group);

    let mut stdout_reader = BufReader::new(child.take_stdout().expect("piped stdout"));
    let mut ready_line = String::new();
    tokio::time::timeout(
        Duration::from_secs(5),
        stdout_reader.read_line(&mut ready_line),
    )
    .await
    .expect("timed out waiting for READY")
    .expect("read READY");
    assert_eq!(
        ready_line.trim(),
        format!("READY:{expected_pid}:{expected_group}")
    );

    // Parent inspects /proc/<pid>/status directly (works even when allow_proc_self_status == false!).
    let proc_status = fs::read_to_string(format!("/proc/{expected_pid}/status"))
        .expect("parent reads child /proc/<pid>/status");
    assert!(proc_status.contains("NoNewPrivs:\t1"));
    assert!(proc_status.contains("Seccomp:\t2"));

    let status1 = child.kill_tree().await.expect("kill_tree must succeed");
    assert!(!status1.success());

    // Second call must be idempotent and return cached status.
    let status2 = child
        .kill_tree()
        .await
        .expect("second kill_tree must be idempotent");
    assert_eq!(status1, status2);
    assert!(child.id().is_none());
}

#[tokio::test]
async fn dangerous_kernel_syscalls_return_eperm_in_live_kernel() {
    let policy = ConfinementPolicy::new(probe_bin(), "domain-dangerous-syscalls");
    let (stdout, _) = run_probe_output(&policy, &["dangerous-syscalls"]).await;
    let kv: HashMap<&str, &str> = stdout
        .lines()
        .filter_map(|line| line.split_once('='))
        .collect();
    let eperm = libc::EPERM.to_string();
    assert_eq!(kv.get("PTRACE").copied(), Some(eperm.as_str()));
    assert_eq!(kv.get("UNSHARE").copied(), Some(eperm.as_str()));
    assert_eq!(kv.get("IO_URING").copied(), Some(eperm.as_str()));
    assert_eq!(kv.get("KEYCTL").copied(), Some(eperm.as_str()));
    assert_eq!(kv.get("PRCTL_PDEATHSIG").copied(), Some(eperm.as_str()));
    assert_eq!(kv.get("PRCTL_DUMPABLE").copied(), Some(eperm.as_str()));
    assert_eq!(kv.get("PRCTL_PTRACER").copied(), Some(eperm.as_str()));
    assert_eq!(kv.get("PRLIMIT_PARENT").copied(), Some(eperm.as_str()));
    assert_eq!(kv.get("SETSID").copied(), Some(eperm.as_str()));
    assert_eq!(kv.get("SETPGID").copied(), Some(eperm.as_str()));
    assert_eq!(kv.get("PIDFD_OPEN").copied(), Some(eperm.as_str()));
    assert_eq!(kv.get("OPEN_BY_HANDLE_AT").copied(), Some(eperm.as_str()));
}

#[tokio::test]
async fn t1_c3_kill_tree_and_drop_kill_orphaned_grandchild_even_after_leader_wait() {
    let exe = fs::canonicalize(probe_bin()).expect("canonicalize probe_bin");
    let policy =
        ConfinementPolicy::new(&exe, "domain-orphan-grandchild").with_allow_subprocess(true);

    let mut child = spawn_confined(&policy, ["spawn-orphan-grandchild", exe.to_str().unwrap()])
        .expect("spawn child that leaves orphan grandchild");

    let mut reader = BufReader::new(child.take_stdout().expect("piped stdout"));
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line))
        .await
        .expect("timed out waiting for ORPHAN")
        .expect("read ORPHAN");

    let parts: Vec<&str> = line.trim().split(':').collect();
    assert_eq!(parts.len(), 4, "unexpected ORPHAN line: {line:?}");
    assert_eq!(parts[0], "ORPHAN");
    let grandchild_pid: i32 = parts[3].parse().unwrap();

    // Leader exits and is reaped via wait() FIRST — before kill_tree()!
    let status = child.wait().await.expect("wait for leader exit");
    assert!(status.success());

    // Confirm orphaned grandchild is STILL alive in the process group!
    // SAFETY: signal 0 only checks that the process exists, and kill accesses no user memory.
    let alive_ret = unsafe { libc::kill(grandchild_pid, 0) };
    assert_eq!(
        alive_ret, 0,
        "orphaned grandchild {grandchild_pid} should still be alive after leader exited"
    );

    // Now kill_tree() MUST still signal -pgid even though exit_status is already Some!
    let status2 = child.kill_tree().await.expect("kill_tree after wait");
    assert_eq!(status, status2);

    let mut grandchild_dead = false;
    for _ in 0..50 {
        // SAFETY: signal 0 only checks that the process exists, and kill accesses no user memory.
        if unsafe { libc::kill(grandchild_pid, 0) } != 0
            && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
        {
            grandchild_dead = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        grandchild_dead,
        "orphaned grandchild PID {grandchild_pid} survived kill_tree() after leader wait()"
    );
}

#[tokio::test]
async fn kill_tree_terminates_descendant_grandchild_in_process_group() {
    let exe = fs::canonicalize(probe_bin()).expect("canonicalize probe_bin");
    let policy = ConfinementPolicy::new(&exe, "domain-grandchild-kill").with_allow_subprocess(true);

    let mut child = spawn_confined(&policy, ["spawn-grandchild", exe.to_str().unwrap()])
        .expect("spawn child that spawns grandchild");

    let mut reader = BufReader::new(child.take_stdout().expect("piped stdout"));
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line))
        .await
        .expect("timed out waiting for GRANDCHILD")
        .expect("read GRANDCHILD");

    let parts: Vec<&str> = line.trim().split(':').collect();
    assert_eq!(parts.len(), 4, "unexpected GRANDCHILD line: {line:?}");
    assert_eq!(parts[0], "GRANDCHILD");
    let child_pid: i32 = parts[1].parse().unwrap();
    let child_group: i32 = parts[2].parse().unwrap();
    let grandchild_pid: i32 = parts[3].parse().unwrap();
    assert_eq!(child_pid, child_group);
    assert_ne!(grandchild_pid, child_pid);

    // Confirm grandchild is currently alive.
    // SAFETY: signal 0 only checks that the process exists, and kill accesses no user memory.
    let kill0 = unsafe { libc::kill(grandchild_pid, 0) };
    if kill0 != 0 {
        let err = std::io::Error::last_os_error();
        let mut child_err = String::new();
        if let Some(mut se) = child.take_stderr() {
            let _ = tokio::time::timeout(
                Duration::from_millis(200),
                se.read_to_string(&mut child_err),
            )
            .await;
        }
        let c_status = child.try_wait();
        panic!(
            "grandchild {grandchild_pid} kill(0)={kill0} err={err:?} child_pid={child_pid} child_try_wait={c_status:?} child_stderr={child_err:?}"
        );
    }

    // kill_tree sends SIGKILL to -pgid, killing BOTH child and grandchild!
    let status = child.kill_tree().await.expect("kill_tree");
    assert!(!status.success());

    // Wait briefly for kernel to reap grandchild (adopted by init/subreaper) and confirm it's gone.
    let mut grandchild_dead = false;
    for _ in 0..50 {
        // SAFETY: signal 0 only checks that the process exists, and kill accesses no user memory.
        if unsafe { libc::kill(grandchild_pid, 0) } != 0
            && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
        {
            grandchild_dead = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        grandchild_dead,
        "grandchild PID {grandchild_pid} survived kill_tree()"
    );
}

#[test]
fn kill_process_group_refuses_unsafe_pids() {
    for pid in [0, 1, u32::try_from(i32::MAX).unwrap() + 1, u32::MAX] {
        let error = kill_process_group(pid).expect_err("pid must be refused");
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::InvalidInput,
            "pid {pid} must be refused before any signal is sent"
        );
    }
}

#[tokio::test]
async fn kill_process_group_kills_leader_and_descendant() {
    let exe = probe_bin();
    let mut child = tokio::process::Command::new(&exe)
        .arg("spawn-grandchild")
        .arg(&exe)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .process_group(0)
        .kill_on_drop(true)
        .spawn()
        .expect("spawn unconfined probe");

    let mut reader = BufReader::new(child.stdout.take().expect("piped stdout"));
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line))
        .await
        .expect("timed out waiting for GRANDCHILD")
        .expect("read GRANDCHILD");
    let grandchild_pid: u32 = line
        .trim()
        .rsplit(':')
        .next()
        .and_then(|pid| pid.parse().ok())
        .expect("grandchild pid");

    kill_process_group(child.id().expect("child was not reaped")).expect("kill process group");
    let status = child.wait().await.expect("wait for leader");
    assert!(!status.success());

    let mut grandchild_dead = false;
    for _ in 0..500 {
        let running = fs::read_to_string(format!("/proc/{grandchild_pid}/status"))
            .is_ok_and(|text| !text.contains("State:\tZ") && !text.contains("State:\tX"));
        if !running {
            grandchild_dead = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        grandchild_dead,
        "grandchild PID {grandchild_pid} survived kill_process_group()"
    );
}

#[tokio::test]
async fn dropping_confined_child_kills_process_group() {
    let policy = ConfinementPolicy::new(probe_bin(), "domain-drop-kill");
    let mut child = spawn_confined(&policy, ["sleep-forever"]).expect("spawn sleep-forever");
    let pid = i32::try_from(child.id().expect("child pid")).expect("child pid fits in i32");

    let mut reader = BufReader::new(child.take_stdout().expect("piped stdout"));
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line))
        .await
        .expect("timed out waiting for READY")
        .expect("read READY");
    assert!(line.starts_with("READY:"));

    // Drop without calling wait() or kill_tree(); Drop must SIGKILL -pgid.
    drop(child);

    // Wait briefly until the child is terminated (either ESRCH or zombie 'Z' in /proc/<pid>/stat).
    let mut terminated = false;
    for _ in 0..50 {
        match fs::read_to_string(format!("/proc/{pid}/status")) {
            Err(_) => {
                terminated = true;
                break;
            }
            Ok(status) if status.contains("State:\tZ") || status.contains("State:\tX") => {
                terminated = true;
                break;
            }
            Ok(_) => tokio::time::sleep(Duration::from_millis(10)).await,
        }
    }
    assert!(terminated, "child PID {pid} stayed alive after Drop");
}

#[tokio::test]
async fn allow_proc_self_status_false_denies_proc_self_status_inside_child() {
    let policy =
        ConfinementPolicy::new(probe_bin(), "domain-no-proc").with_allow_proc_self_status(false);

    let (stdout, _) = run_probe_output(&policy, &["read", "/proc/self/status"]).await;
    assert_eq!(
        stdout,
        format!("ERR:PermissionDenied:{}", libc::EACCES),
        "when allow_proc_self_status=false, even /proc/self/status must be denied with EACCES"
    );
}

#[test]
fn fail_closed_policy_validation_and_domain_compatibility() {
    // Empty authorization domain must be rejected.
    let bad_domain = ConfinementPolicy::new(probe_bin(), "   ");
    assert!(matches!(
        spawn_confined(&bad_domain, std::iter::empty::<&str>()),
        Err(ConfinementError::InvalidPolicy { .. })
    ));

    // Missing executable must be rejected.
    let bad_exec = ConfinementPolicy::new("/nonexistent/oms-binary-does-not-exist", "domain-a");
    assert!(matches!(
        spawn_confined(&bad_exec, std::iter::empty::<&str>()),
        Err(ConfinementError::InvalidExecPath { .. })
    ));

    // Missing authorized read-only path must fail closed rather than silently skipping.
    let bad_ro = ConfinementPolicy::new(probe_bin(), "domain-a")
        .with_read_only_path("/nonexistent/oms-ro-path-does-not-exist");
    assert!(matches!(
        spawn_confined(&bad_ro, std::iter::empty::<&str>()),
        Err(ConfinementError::LandlockSetupFailed { .. })
    ));

    // Too-small RLIMIT_NOFILE must fail closed.
    let bad_nofile = ConfinementPolicy::new(probe_bin(), "domain-a").with_rlimits(ResourceLimits {
        max_open_files: Some(2),
        ..ResourceLimits::default()
    });
    assert!(matches!(
        bad_nofile.validate(),
        Err(ConfinementError::InvalidPolicy { .. })
    ));

    // Authorization domain compatibility guard (RFC-0001 §4.3 B5).
    let p_a1 = ConfinementPolicy::new(probe_bin(), "domain-a");
    let p_a2 = ConfinementPolicy::new(probe_bin(), "domain-a");
    let p_b = ConfinementPolicy::new(probe_bin(), "domain-b");
    let p_a_net = ConfinementPolicy::new(probe_bin(), "domain-a").with_allow_network(true);

    assert!(p_a1.is_domain_compatible(&p_a2));
    assert!(!p_a1.is_domain_compatible(&p_b));
    assert!(!p_a1.is_domain_compatible(&p_a_net));
}
