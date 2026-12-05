// SPDX-License-Identifier: MPL-2.0

//! Process freeze / resume / terminate tests against real child processes.

#![cfg(windows)]

use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use s8guard_pal::PlatformSecurity;
use s8guard_pal_win::{WindowsPlatform, TERMINATION_EXIT_CODE};
use s8guard_types::S8Error;

/// Spawns `ping -n <count> 127.0.0.1`, which runs for roughly `count - 1` s.
fn spawn_ping(count: u32) -> Child {
    Command::new("ping")
        .args(["-n", &count.to_string(), "127.0.0.1"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn ping.exe")
}

fn wait_with_timeout(child: &mut Child, timeout: Duration) -> Option<ExitStatus> {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if let Some(status) = child.try_wait().expect("try_wait") {
            return Some(status);
        }
        sleep(Duration::from_millis(100));
    }
    None
}

/// Kills the child if a test assertion fails midway.
struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn protected_pids_are_refused() {
    let pal = WindowsPlatform::new();
    for pid in [0, 4, std::process::id()] {
        assert!(matches!(
            pal.suspend_process(pid),
            Err(S8Error::Platform(_))
        ));
        assert!(matches!(
            pal.terminate_process(pid),
            Err(S8Error::Platform(_))
        ));
        assert!(matches!(pal.resume_process(pid), Err(S8Error::Platform(_))));
    }
}

#[test]
fn nonexistent_pid_is_an_error_not_a_panic() {
    let pal = WindowsPlatform::new();
    // PIDs are multiples of 4; this one is never assigned.
    let bogus = 0xFFFF_FFF0;
    assert!(pal.suspend_process(bogus).is_err());
    assert!(pal.terminate_process(bogus).is_err());
    assert!(pal.resume_process(bogus).is_err());
}

#[test]
fn suspend_freezes_and_resume_thaws_a_process() {
    let pal = WindowsPlatform::new();
    // Unsuspended, this child exits by itself after about 1 second.
    let mut guard = ChildGuard(spawn_ping(2));
    let pid = guard.0.id();

    pal.suspend_process(pid).expect("suspend child");
    sleep(Duration::from_secs(3));
    assert!(
        guard.0.try_wait().expect("try_wait").is_none(),
        "a suspended process must not make progress and exit"
    );

    pal.resume_process(pid).expect("resume child");
    let status = wait_with_timeout(&mut guard.0, Duration::from_secs(20))
        .expect("resumed child must run to completion");
    assert!(status.success(), "ping exited with {status:?}");
}

#[test]
fn terminate_kills_a_suspended_process_with_guard_exit_code() {
    let pal = WindowsPlatform::new();
    let mut guard = ChildGuard(spawn_ping(60));
    let pid = guard.0.id();

    pal.suspend_process(pid).expect("suspend child");
    pal.terminate_process(pid).expect("terminate child");

    let status = wait_with_timeout(&mut guard.0, Duration::from_secs(10))
        .expect("terminated child must exit promptly");
    assert_eq!(status.code(), Some(TERMINATION_EXIT_CODE as i32));
}
