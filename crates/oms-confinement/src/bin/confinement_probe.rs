//! Verification helper binary spawned under `oms-confinement` in integration tests.

use std::{
    env,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    net::{TcpStream, UdpSocket},
    os::unix::net::{UnixListener, UnixStream},
    process::Command,
};

fn format_io_err(e: &io::Error) -> String {
    format!("ERR:{:?}:{}", e.kind(), e.raw_os_error().unwrap_or(-1))
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: confinement_probe <subcommand> [args...]");
        std::process::exit(2);
    }

    match args[1].as_str() {
        "read" => {
            let path = args.get(2).expect("missing path");
            match fs::read_to_string(path) {
                Ok(content) => println!("OK:{content}"),
                Err(e) => println!("{}", format_io_err(&e)),
            }
        }
        "write" => {
            let path = args.get(2).expect("missing path");
            let content = args.get(3).map(String::as_str).unwrap_or("probe");
            let res = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(path)
                .and_then(|mut f| f.write_all(content.as_bytes()));
            match res {
                Ok(()) => println!("OK"),
                Err(e) => println!("{}", format_io_err(&e)),
            }
        }
        "tcp-connect" => {
            let addr = args.get(2).expect("missing addr");
            match TcpStream::connect(addr) {
                Ok(_) => println!("OK"),
                Err(e) => println!("{}", format_io_err(&e)),
            }
        }
        "udp-bind" => {
            let addr = args.get(2).expect("missing addr");
            match UdpSocket::bind(addr) {
                Ok(_) => println!("OK"),
                Err(e) => println!("{}", format_io_err(&e)),
            }
        }
        "unix-connect" => {
            let path = args.get(2).expect("missing unix socket path");
            match UnixStream::connect(path) {
                Ok(_) => println!("OK"),
                Err(e) => println!("{}", format_io_err(&e)),
            }
        }
        "unix-bind" => {
            let path = args.get(2).expect("missing unix socket path");
            match UnixListener::bind(path) {
                Ok(_) => println!("OK"),
                Err(e) => println!("{}", format_io_err(&e)),
            }
        }
        "dangerous-syscalls" => {
            #[cfg(target_os = "linux")]
            {
                let ptrace_ret = unsafe { libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) };
                let ptrace_err = if ptrace_ret < 0 {
                    io::Error::last_os_error().raw_os_error().unwrap_or(-1)
                } else {
                    0
                };
                println!("PTRACE={ptrace_err}");

                let unshare_ret = unsafe { libc::unshare(libc::CLONE_NEWUSER) };
                let unshare_err = if unshare_ret < 0 {
                    io::Error::last_os_error().raw_os_error().unwrap_or(-1)
                } else {
                    0
                };
                println!("UNSHARE={unshare_err}");

                // io_uring_setup = 425 on x86_64 and aarch64
                let uring_ret =
                    unsafe { libc::syscall(425, 1u32, std::ptr::null_mut::<libc::c_void>()) };
                let uring_err = if uring_ret < 0 {
                    io::Error::last_os_error().raw_os_error().unwrap_or(-1)
                } else {
                    0
                };
                println!("IO_URING={uring_err}");

                let keyctl_ret = unsafe { libc::syscall(libc::SYS_keyctl, 0, 0, 0, 0, 0) };
                let keyctl_err = if keyctl_ret < 0 {
                    io::Error::last_os_error().raw_os_error().unwrap_or(-1)
                } else {
                    0
                };
                println!("KEYCTL={keyctl_err}");

                // T1-C3 hardened escape/lifecycle syscalls
                let pdeath_ret = unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, 0, 0, 0, 0) };
                let pdeath_err = if pdeath_ret < 0 {
                    io::Error::last_os_error().raw_os_error().unwrap_or(-1)
                } else {
                    0
                };
                println!("PRCTL_PDEATHSIG={pdeath_err}");

                let dumpable_ret = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) };
                let dumpable_err = if dumpable_ret < 0 {
                    io::Error::last_os_error().raw_os_error().unwrap_or(-1)
                } else {
                    0
                };
                println!("PRCTL_DUMPABLE={dumpable_err}");

                let ptracer_ret = unsafe { libc::prctl(0x5961_6d61, 0, 0, 0, 0) };
                let ptracer_err = if ptracer_ret < 0 {
                    io::Error::last_os_error().raw_os_error().unwrap_or(-1)
                } else {
                    0
                };
                println!("PRCTL_PTRACER={ptracer_err}");

                let setsid_ret = unsafe { libc::setsid() };
                let setsid_err = if setsid_ret < 0 {
                    io::Error::last_os_error().raw_os_error().unwrap_or(-1)
                } else {
                    0
                };
                println!("SETSID={setsid_err}");

                let setpgid_ret = unsafe { libc::setpgid(0, 0) };
                let setpgid_err = if setpgid_ret < 0 {
                    io::Error::last_os_error().raw_os_error().unwrap_or(-1)
                } else {
                    0
                };
                println!("SETPGID={setpgid_err}");

                // pidfd_open = 434 on x86_64 and aarch64
                let pidfd_ret = unsafe { libc::syscall(434, libc::getpid(), 0u32) };
                let pidfd_err = if pidfd_ret < 0 {
                    io::Error::last_os_error().raw_os_error().unwrap_or(-1)
                } else {
                    unsafe { libc::close(pidfd_ret as i32) };
                    0
                };
                println!("PIDFD_OPEN={pidfd_err}");

                let open_handle_ret = unsafe {
                    libc::syscall(
                        libc::SYS_open_by_handle_at,
                        libc::AT_FDCWD,
                        std::ptr::null_mut::<libc::c_void>(),
                        0,
                    )
                };
                let open_handle_err = if open_handle_ret < 0 {
                    io::Error::last_os_error().raw_os_error().unwrap_or(-1)
                } else {
                    unsafe { libc::close(open_handle_ret as i32) };
                    0
                };
                println!("OPEN_BY_HANDLE_AT={open_handle_err}");
            }
        }
        "spawn-orphan-grandchild" => {
            let self_exe = args.get(2).expect("missing self exe path");
            let mut grandchild = Command::new(self_exe)
                .arg("sleep-forever")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .expect("spawn orphan grandchild");
            // Drop stdin pipe so grandchild sees EOF and enters its sleep loop (no /dev/null needed under Landlock).
            drop(grandchild.stdin.take());
            let mut g_stdout =
                io::BufReader::new(grandchild.stdout.take().expect("grandchild piped stdout"));
            let mut ready_line = String::new();
            io::BufRead::read_line(&mut g_stdout, &mut ready_line)
                .expect("read READY from grandchild");
            assert!(
                ready_line.starts_with("READY:"),
                "unexpected grandchild banner: {ready_line:?}"
            );
            let gpid = grandchild.id();
            #[cfg(target_os = "linux")]
            {
                let pid = unsafe { libc::getpid() };
                let pgid = unsafe { libc::getpgrp() };
                println!("ORPHAN:{pid}:{pgid}:{gpid}");
                let _ = io::stdout().flush();
            }
            // Intentionally exit leader immediately without waiting on grandchild!
        }
        "spawn-grandchild" => {
            let self_exe = args.get(2).expect("missing self exe path");
            let mut grandchild = Command::new(self_exe)
                .arg("sleep-forever")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .expect("spawn grandchild");
            // Take ownership of stdin BEFORE `grandchild.wait()` because `std::process::Child::wait`
            // automatically drops `self.stdin`, which would immediately send EOF to `sleep-forever`!
            let _held_stdin = grandchild.stdin.take().expect("grandchild piped stdin");
            let mut g_stdout =
                io::BufReader::new(grandchild.stdout.take().expect("grandchild piped stdout"));
            let mut ready_line = String::new();
            io::BufRead::read_line(&mut g_stdout, &mut ready_line)
                .expect("read READY from grandchild");
            assert!(
                ready_line.starts_with("READY:"),
                "unexpected grandchild banner: {ready_line:?}"
            );
            let gpid = grandchild.id();
            #[cfg(target_os = "linux")]
            {
                let pid = unsafe { libc::getpid() };
                let pgid = unsafe { libc::getpgrp() };
                println!("GRANDCHILD:{pid}:{pgid}:{gpid}");
                let _ = io::stdout().flush();
            }
            let _ = grandchild.wait();
            drop(_held_stdin);
        }
        "fork" => {
            #[cfg(target_os = "linux")]
            {
                let pid = unsafe { libc::fork() };
                if pid == 0 {
                    unsafe { libc::_exit(0) };
                } else if pid < 0 {
                    let e = io::Error::last_os_error();
                    println!("{}", format_io_err(&e));
                } else {
                    let mut status = 0;
                    unsafe { libc::waitpid(pid, &mut status, 0) };
                    println!("OK");
                }
            }
        }
        "spawn-cmd" => {
            let bin = args.get(2).expect("missing bin");
            match Command::new(bin).status() {
                Ok(status) => println!("OK:{}", status.code().unwrap_or(-1)),
                Err(e) => println!("{}", format_io_err(&e)),
            }
        }
        "inspect-env-fd" => {
            let secret_env_key = args.get(2).expect("missing env key");
            let check_fd: i32 = args
                .get(3)
                .expect("missing fd")
                .parse()
                .expect("invalid fd");

            // 1. /proc/self/status read
            match fs::read_to_string("/proc/self/status") {
                Ok(status) => {
                    let mut nnp = "MISSING".to_owned();
                    let mut seccomp = "MISSING".to_owned();
                    let mut seccomp_filters = "MISSING".to_owned();
                    for line in status.lines() {
                        if let Some(v) = line.strip_prefix("NoNewPrivs:") {
                            nnp = v.trim().to_owned();
                        } else if let Some(v) = line.strip_prefix("Seccomp:") {
                            seccomp = v.trim().to_owned();
                        } else if let Some(v) = line.strip_prefix("Seccomp_filters:") {
                            seccomp_filters = v.trim().to_owned();
                        }
                    }
                    println!("PROC_STATUS=OK");
                    println!("NO_NEW_PRIVS={nnp}");
                    println!("SECCOMP={seccomp}");
                    println!("SECCOMP_FILTERS={seccomp_filters}");
                }
                Err(e) => {
                    println!("PROC_STATUS={}", format_io_err(&e));
                }
            }

            // 2. prctl(PR_GET_NO_NEW_PRIVS)
            #[cfg(target_os = "linux")]
            {
                let nnp_prctl = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
                println!("PRCTL_NO_NEW_PRIVS={nnp_prctl}");
            }

            // 3. Environment variable isolation
            match env::var(secret_env_key) {
                Ok(val) => println!("SECRET_ENV=PRESENT:{val}"),
                Err(_) => println!("SECRET_ENV=ABSENT"),
            }
            match env::var("ALLOWED_TEST_VAR") {
                Ok(val) => println!("ALLOWED_ENV=PRESENT:{val}"),
                Err(_) => println!("ALLOWED_ENV=ABSENT"),
            }

            // 4. Parent non-CLOEXEC FD hygiene check
            #[cfg(target_os = "linux")]
            {
                let fd_ret = unsafe { libc::fcntl(check_fd, libc::F_GETFD) };
                if fd_ret < 0 {
                    let e = io::Error::last_os_error();
                    println!("EXTRA_FD=CLOSED:{}", e.raw_os_error().unwrap_or(-1));
                } else {
                    println!("EXTRA_FD=LEAKED:{fd_ret}");
                }
            }

            // 5. Working directory hygiene
            match env::current_dir() {
                Ok(cwd) => println!("CWD={}", cwd.display()),
                Err(e) => println!("CWD={}", format_io_err(&e)),
            }

            // 6. RLIMIT_CORE and RLIMIT_NOFILE verification
            #[cfg(target_os = "linux")]
            {
                let mut rl_core = libc::rlimit {
                    rlim_cur: 999,
                    rlim_max: 999,
                };
                if unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut rl_core) } == 0 {
                    println!("RLIMIT_CORE={}:{}", rl_core.rlim_cur, rl_core.rlim_max);
                }
                let mut rl_nofile = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl_nofile) } == 0 {
                    println!(
                        "RLIMIT_NOFILE={}:{}",
                        rl_nofile.rlim_cur, rl_nofile.rlim_max
                    );
                }
            }
        }
        "tokio-check" => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio current_thread runtime must build inside confinement");

            rt.block_on(async {
                use tokio::{
                    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
                    sync::mpsc,
                    time::{Duration, sleep},
                };

                let (tx, mut rx) = mpsc::channel::<u32>(4);
                tx.send(7).await.expect("mpsc send");
                let v = rx.recv().await.expect("mpsc recv");
                assert_eq!(v, 7);

                sleep(Duration::from_millis(10)).await;

                // Also verify OS thread creation (clone3 -> ENOSYS fallback to clone(CLONE_THREAD))
                let computed = tokio::task::spawn_blocking(|| 21u32 * 2)
                    .await
                    .expect("spawn_blocking must work under seccomp");
                assert_eq!(computed, 42);

                let mut reader = BufReader::new(tokio::io::stdin());
                let mut line = String::new();
                reader.read_line(&mut line).await.expect("read stdin line");
                let trimmed = line.trim_end_matches(['\r', '\n']);

                let mut out = tokio::io::stdout();
                out.write_all(format!("TOKIO_OK:{computed}:{trimmed}\n").as_bytes())
                    .await
                    .expect("write stdout");
                out.flush().await.expect("flush stdout");
            });
        }
        "sleep-forever" => {
            #[cfg(target_os = "linux")]
            {
                let pid = unsafe { libc::getpid() };
                let pgid = unsafe { libc::getpgrp() };
                println!("READY:{pid}:{pgid}");
                let _ = io::stdout().flush();
            }
            let mut buf = [0u8; 16];
            if io::stdin().read(&mut buf).unwrap_or(0) == 0 {
                // Keep sleeping if stdin is /dev/null (used by spawn-orphan-grandchild).
                std::thread::sleep(std::time::Duration::from_secs(60));
            }
        }
        other => {
            eprintln!("unknown subcommand: {other}");
            std::process::exit(2);
        }
    }
}
