//! Isolated Linux FD-exhaustion (`EMFILE`) regression test for supervised `proc` units.
//!
//! Runs in its own integration test binary so saturating the process file-descriptor table cannot
//! interfere with unrelated tests running in parallel.

#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used, reason = "test code")]

#[cfg(target_os = "linux")]
fn soft_nofile_limit() -> Option<u64> {
    let limits = std::fs::read_to_string("/proc/self/limits").ok()?;
    for line in limits.lines() {
        if let Some(rest) = line.strip_prefix("Max open files") {
            let first = rest.split_whitespace().next()?;
            return first.parse::<u64>().ok();
        }
    }
    None
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn supervised_unit_survives_transient_fd_exhaustion_without_false_kill() {
    use std::{collections::BTreeMap, fs::File, time::Duration};

    use oms_daemon::{
        ProcUnitSpec, ProcUnitStatus, ProcUnitSupervisor, ReadinessProbe,
        proc_supervisor::UnitRestartPolicy,
    };

    const MAX_TEST_OPEN_FDS: usize = 65_536;

    let supervisor = ProcUnitSupervisor::new();
    let started = supervisor
        .start_unit(ProcUnitSpec {
            unit_id: "healthy-under-emfile".to_owned(),
            scope_label: None,
            program: "/bin/sleep".to_owned(),
            args: vec!["60".to_owned()],
            cwd: None,
            env: BTreeMap::new(),
            log_dir: None,
            readiness: ReadinessProbe::None,
            restart_policy: UnitRestartPolicy::Never,
        })
        .unwrap();
    assert_eq!(started.unit_id, "healthy-under-emfile");

    let mut pid = None;
    for _ in 0..80 {
        if let Some(snap) = supervisor.inspect_unit("healthy-under-emfile") {
            if snap.status == ProcUnitStatus::Ready && snap.pid.is_some() {
                pid = snap.pid;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let child_pid = pid.expect("supervised sleep unit should reach Ready with a PID");

    let soft_limit = soft_nofile_limit();

    // Exhaust the process FD limit (EMFILE) so `/proc/{pid}/stat` reads fail transiently.
    let mut held_fds: Vec<File> = Vec::new();
    let mut hit_emfile = false;
    for _ in 0..MAX_TEST_OPEN_FDS {
        match File::open("/dev/null") {
            Ok(file) => held_fds.push(file),
            Err(error) if error.raw_os_error() == Some(libc::EMFILE) => {
                hit_emfile = true;
                break;
            }
            Err(_) => break,
        }
    }

    if let Some(limit) = soft_limit {
        if limit <= u64::try_from(MAX_TEST_OPEN_FDS).unwrap_or(u64::MAX) {
            assert!(
                hit_emfile,
                "expected to hit EMFILE with soft RLIMIT_NOFILE={limit}, opened {} FDs",
                held_fds.len()
            );
        }
    }

    if hit_emfile {
        // Confirm the exact bug trigger: `process_is_running` falsely reports `false` under EMFILE.
        assert!(
            !oms_confinement::process_is_running(child_pid),
            "expected process_is_running to fail under EMFILE"
        );
        // Wait well beyond the old 25ms poll interval while FDs remain exhausted.
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    drop(held_fds);

    let after = supervisor
        .inspect_unit("healthy-under-emfile")
        .expect("unit snapshot must remain present");
    assert_eq!(
        after.status,
        ProcUnitStatus::Ready,
        "healthy unit must NOT be killed during transient EMFILE: {after:?}"
    );
    assert!(
        oms_confinement::process_is_running(child_pid),
        "supervised child PID {child_pid} must still be alive after EMFILE subsides"
    );

    let stopped = supervisor.stop_unit("healthy-under-emfile").await.unwrap();
    assert_eq!(stopped.status, ProcUnitStatus::Stopped);
}
