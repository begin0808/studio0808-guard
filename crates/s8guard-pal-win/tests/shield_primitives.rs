// SPDX-License-Identifier: MPL-2.0

//! FC-09 shield primitives against the real Win32 APIs: `ReadDirectoryChangesW`
//! watcher, Restart Manager file-holder attribution, PID-reuse-safe freezing,
//! hidden-attribute decoys and the write-completion probe.

#![cfg(windows)]

mod common;

use std::fs::{self, File};
use std::os::windows::fs::MetadataExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use s8guard_pal::PlatformSecurity;
use s8guard_pal_win::{
    processes_using_file, query_process_identity, DirChangeKind, DirectoryWatcher, WatchBatch,
    WatchFilter, WindowsPlatform,
};
use s8guard_types::S8Error;

const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Spawns `ping` with its stdout redirected into `holder`, so the child (and
/// only the child) keeps a write handle on that file for ~`secs` seconds.
fn spawn_file_holder(holder: &Path, secs: u32) -> ChildGuard {
    let file = File::create(holder).expect("create held file");
    let child = Command::new("ping")
        .args(["-n", &secs.to_string(), "127.0.0.1"])
        .stdin(Stdio::null())
        .stdout(Stdio::from(file))
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn ping.exe");
    ChildGuard(child)
}

/// Collects watcher changes until `pred` is satisfied or `timeout` elapses.
fn collect_until(
    watcher: &mut DirectoryWatcher,
    timeout: Duration,
    mut pred: impl FnMut(&[(DirChangeKind, String)]) -> bool,
) -> Vec<(DirChangeKind, String)> {
    let start = Instant::now();
    let mut seen = Vec::new();
    while start.elapsed() < timeout {
        match watcher
            .next_batch(Duration::from_millis(100))
            .expect("next_batch")
        {
            WatchBatch::Changes(changes) => {
                for c in changes {
                    let name = c
                        .path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    seen.push((c.kind, name));
                }
                if pred(&seen) {
                    break;
                }
            }
            WatchBatch::Overflow | WatchBatch::Timeout => {}
        }
    }
    seen
}

#[test]
fn watcher_reports_create_modify_rename_delete() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut watcher =
        DirectoryWatcher::open(dir.path(), true, WatchFilter::content_changes()).expect("watch");
    assert!(watcher.root().is_absolute());
    // Arm the kernel read before generating changes.
    assert_eq!(
        watcher
            .next_batch(Duration::from_millis(10))
            .expect("arm watcher"),
        WatchBatch::Timeout
    );

    let a = dir.path().join("payload.bin");
    fs::write(&a, b"first").expect("write");
    fs::write(&a, b"second write, longer").expect("rewrite");
    let b = dir.path().join("payload.bin.locked");
    fs::rename(&a, &b).expect("rename");
    fs::remove_file(&b).expect("delete");

    let seen = collect_until(&mut watcher, Duration::from_secs(5), |s| {
        s.iter()
            .any(|(k, n)| *k == DirChangeKind::Removed && n == "payload.bin.locked")
    });
    let has = |kind: DirChangeKind, name: &str| seen.iter().any(|(k, n)| *k == kind && n == name);
    assert!(has(DirChangeKind::Added, "payload.bin"), "{seen:?}");
    assert!(has(DirChangeKind::Modified, "payload.bin"), "{seen:?}");
    assert!(has(DirChangeKind::RenamedOld, "payload.bin"), "{seen:?}");
    assert!(
        has(DirChangeKind::RenamedNew, "payload.bin.locked"),
        "{seen:?}"
    );
    assert!(
        has(DirChangeKind::Removed, "payload.bin.locked"),
        "{seen:?}"
    );
}

#[test]
fn reading_a_file_does_not_generate_events() {
    let dir = tempfile::tempdir().expect("tempdir");
    let target = dir.path().join("scanned.txt");
    fs::write(&target, b"content scanned by the shield").expect("write");

    let mut watcher =
        DirectoryWatcher::open(dir.path(), false, WatchFilter::content_changes()).expect("watch");
    let _ = watcher.next_batch(Duration::from_millis(10)).expect("arm");

    // The shield's own read-only scan path.
    let pal = WindowsPlatform::new();
    let mut file = pal.open_safe_readonly(&target).expect("open");
    let mut buf = Vec::new();
    std::io::Read::read_to_end(&mut file, &mut buf).expect("read");
    drop(file);

    let seen = collect_until(&mut watcher, Duration::from_millis(600), |s| !s.is_empty());
    assert!(seen.is_empty(), "read-only scan produced events: {seen:?}");
}

#[test]
fn watcher_refuses_junction_roots_and_files() {
    let fx = common::JunctionFixture::new();
    let err = DirectoryWatcher::open(&fx.junction, true, WatchFilter::content_changes())
        .expect_err("junction root must be refused");
    assert!(
        matches!(err, S8Error::ReparsePointBlocked { .. }),
        "{err:?}"
    );

    let through = fx.junction.join("sub");
    let err = DirectoryWatcher::open(&through, true, WatchFilter::content_changes())
        .expect_err("junction ancestor must be refused");
    assert!(
        matches!(err, S8Error::ReparsePointBlocked { .. }),
        "{err:?}"
    );

    assert!(DirectoryWatcher::open(&fx.victim, false, WatchFilter::content_changes()).is_err());
}

#[test]
fn dropping_a_watcher_with_a_pending_read_is_prompt() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut watcher =
        DirectoryWatcher::open(dir.path(), true, WatchFilter::content_changes()).expect("watch");
    let _ = watcher.next_batch(Duration::from_millis(1)).expect("arm");
    let start = Instant::now();
    drop(watcher);
    assert!(start.elapsed() < Duration::from_secs(2));
    // The directory is not left locked by a leaked handle.
    drop(dir);
}

#[test]
fn watcher_can_move_to_another_thread() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut watcher =
        DirectoryWatcher::open(dir.path(), false, WatchFilter::content_changes()).expect("watch");
    let path = dir.path().join("cross_thread.txt");
    let handle = std::thread::spawn(move || {
        let _ = watcher.next_batch(Duration::from_millis(10)).expect("arm");
        fs::write(&path, b"x").expect("write");
        collect_until(&mut watcher, Duration::from_secs(5), |s| {
            s.iter().any(|(_, n)| n == "cross_thread.txt")
        })
    });
    let seen = handle.join().expect("thread");
    assert!(seen.iter().any(|(_, n)| n == "cross_thread.txt"));
}

#[test]
fn restart_manager_attributes_open_file_to_holder_process() {
    let dir = tempfile::tempdir().expect("tempdir");
    let held = dir.path().join("held_by_child.txt");
    let guard = spawn_file_holder(&held, 30);
    let child_pid = guard.0.id();

    let identity = query_process_identity(child_pid).expect("child identity");
    assert!(identity.image_name.eq_ignore_ascii_case("ping.exe"));

    let start = Instant::now();
    let mut holders = Vec::new();
    while start.elapsed() < Duration::from_secs(5) {
        holders = processes_using_file(&held).expect("RmGetList");
        if holders.iter().any(|p| p.pid == child_pid) {
            break;
        }
        sleep(Duration::from_millis(50));
    }
    let entry = holders
        .iter()
        .find(|p| p.pid == child_pid)
        .unwrap_or_else(|| panic!("child {child_pid} not reported: {holders:?}"));
    assert_eq!(
        entry.start_time, identity.creation_time,
        "Restart Manager start time must match GetProcessTimes"
    );

    // Write-completion probe sees the active writer.
    let pal = WindowsPlatform::new();
    assert!(pal.is_file_write_locked(&held).expect("probe"));

    drop(guard);
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(5) {
        if processes_using_file(&held)
            .expect("RmGetList")
            .iter()
            .all(|p| p.pid != child_pid)
        {
            break;
        }
        sleep(Duration::from_millis(50));
    }
    assert!(!pal.is_file_write_locked(&held).expect("probe after exit"));

    let unused = dir.path().join("nobody_holds_this.txt");
    fs::write(&unused, b"idle").expect("write");
    assert!(processes_using_file(&unused).expect("RmGetList").is_empty());
}

#[test]
fn verified_suspend_rejects_pid_reuse_and_freezes_matching_identity() {
    let dir = tempfile::tempdir().expect("tempdir");
    let guard = spawn_file_holder(&dir.path().join("out.txt"), 60);
    let pid = guard.0.id();
    let pal = WindowsPlatform::new();
    let identity = query_process_identity(pid).expect("identity");

    let err = pal
        .suspend_process_verified(pid, Some(identity.creation_time.wrapping_add(1)))
        .expect_err("stale identity must be refused");
    assert!(err.to_string().contains("PID reuse"), "{err}");

    pal.suspend_process_verified(pid, Some(identity.creation_time))
        .expect("suspend matching identity");
    pal.resume_process(pid).expect("resume");
    pal.terminate_process_verified(pid, Some(identity.creation_time))
        .expect("terminate");
}

#[test]
fn hidden_attribute_is_set_without_following_junctions() {
    let dir = tempfile::tempdir().expect("tempdir");
    let decoy = dir.path().join("!00_decoy_s8canary.txt");
    fs::write(&decoy, b"decoy").expect("write");
    let pal = WindowsPlatform::new();
    pal.set_hidden_attribute(&decoy).expect("hide");
    let attrs = fs::metadata(&decoy).expect("meta").file_attributes();
    assert_ne!(attrs & FILE_ATTRIBUTE_HIDDEN, 0);
    assert_eq!(fs::read(&decoy).expect("read"), b"decoy");

    let fx = common::JunctionFixture::new();
    let through = fx.junction.join("kernel_like.dll");
    let err = pal
        .set_hidden_attribute(&through)
        .expect_err("junction must be refused");
    assert!(
        matches!(err, S8Error::ReparsePointBlocked { .. }),
        "{err:?}"
    );
    let victim_attrs = fs::metadata(&fx.victim).expect("meta").file_attributes();
    assert_eq!(victim_attrs & FILE_ATTRIBUTE_HIDDEN, 0);
    fx.assert_victims_intact();
}

#[test]
fn final_path_resolution_sees_through_junctions_for_comparison() {
    let fx = common::JunctionFixture::new();
    let pal = WindowsPlatform::new();
    let via_link = pal.resolve_final_path(&fx.junction).expect("resolve link");
    let direct = pal
        .resolve_final_path(&fx.protected)
        .expect("resolve direct");
    assert!(via_link
        .to_string_lossy()
        .eq_ignore_ascii_case(&direct.to_string_lossy()));
}
