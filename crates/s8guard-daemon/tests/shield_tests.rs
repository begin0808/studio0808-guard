// SPDX-License-Identifier: MPL-2.0

//! FC-09 end-to-end tests for the real-time shields hosted by `s8guard-daemon`
//! (Windows only; all Win32 work happens in `s8guard-pal-win`):
//!
//! 1. Hot-folder shield: a burst of 20 writes is debounced into exactly one
//!    scan, and the detection reaches IPC clients as `ShieldAlert` < 1 s after
//!    the final write.
//! 2. Anti-feedback-loop: the guard's own data directory and canary decoys
//!    inside a hot folder are never scanned.
//! 3. `UpdateConfig` starts/stops both shields live; `DaemonStatus` reports
//!    the real state; decoys are deployed hidden and removed on disable and on
//!    daemon shutdown.
//! 4. Harmless simulated ransomware: a helper child process (this test binary
//!    re-executed) overwrites a decoy and keeps it open; the canary shield
//!    attributes it via Restart Manager, freezes it (heartbeat stops), alerts,
//!    and the test terminates it through the frozen-process API.
//! 5. The guard never freezes itself; deleted decoys raise an alert-only
//!    `ShieldAlert` and are re-deployed after the heal cool-down.
//!
//! Red line 5: no live malware and no plaintext EICAR; detections use a
//! harmless synthetic YARA marker.

#![cfg(windows)]

use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use s8guard_daemon::{
    DaemonOptions, IpcClient, RunningDaemon, ShieldOptions, CANARY_SHIELD, HOT_FOLDER_SHIELD,
};
use s8guard_pal_win::TERMINATION_EXIT_CODE;
use s8guard_types::{AppConfig, IpcEvent, ScanVerdict};
use tempfile::tempdir;
use tokio::sync::broadcast;
use uuid::Uuid;

const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
const DECOYS_PER_FOLDER: usize = 4;
const VICTIM_DECOY: &str = "!00_Financial_Backup_2026_s8canary.xlsx";
const HELPER_TARGET_ENV: &str = "S8GUARD_FC09_HELPER_TARGET";
const HELPER_HEARTBEAT_ENV: &str = "S8GUARD_FC09_HELPER_HEARTBEAT";

/// Harmless synthetic marker matched by the test-only YARA rule below.
const SYNTHETIC_MARKER: &[u8] = b"STUDIO0808_GUARD_FC09_SYNTHETIC_HOTFOLDER_MARKER_42817";

const SYNTHETIC_YARA: &str = r#"
rule S8_FC09_Synthetic_HotFolder_Threat {
    meta:
        threat_name = "Test.Synthetic.FC09.HotFolder"
        severity = "high"
        description = "Harmless synthetic marker for FC-09 hot-folder tests"
    strings:
        $marker = "STUDIO0808_GUARD_FC09_SYNTHETIC_HOTFOLDER_MARKER_42817"
    condition:
        $marker
}
"#;

fn endpoint(tag: &str) -> String {
    format!(r"\\.\pipe\s8guard-test-fc09-{tag}-{}", Uuid::new_v4())
}

fn options(tag: &str, data_dir: PathBuf, cfg: AppConfig) -> DaemonOptions {
    let mut opts = DaemonOptions::new(data_dir);
    opts.ipc_endpoint = endpoint(tag);
    opts.initial_config = Some(cfg);
    opts.extra_yara_sources = vec![(
        "test/synthetic_fc09.yar".to_string(),
        SYNTHETIC_YARA.to_string(),
    )];
    opts.shields = ShieldOptions::default();
    opts
}

fn offline_config(realtime: bool, canary: bool) -> AppConfig {
    AppConfig {
        offline_mode: true,
        realtime_hot_folders_enabled: realtime,
        canary_shield_enabled: canary,
        ..AppConfig::default()
    }
}

fn mkdir(path: &Path) -> PathBuf {
    fs::create_dir_all(path).expect("create dir");
    path.to_path_buf()
}

fn file_name_of(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn is_hidden(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.file_attributes() & FILE_ATTRIBUTE_HIDDEN != 0)
        .unwrap_or(false)
}

fn decoys_in(dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| file_name_of(p).contains("s8canary"))
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

/// Waits for the first `ShieldAlert` matching `pred`.
async fn wait_for_alert(
    events: &mut broadcast::Receiver<IpcEvent>,
    timeout: Duration,
    mut pred: impl FnMut(&str, &Path, Option<u32>, &str) -> bool,
) -> Option<(String, PathBuf, Option<u32>, String)> {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        match tokio::time::timeout(remaining, events.recv()).await {
            Ok(Ok(IpcEvent::ShieldAlert {
                shield_type,
                path,
                pid,
                action_taken,
            })) => {
                if pred(&shield_type, &path, pid, &action_taken) {
                    return Some((shield_type, path, pid, action_taken));
                }
            }
            Ok(Ok(_)) | Ok(Err(broadcast::error::RecvError::Lagged(_))) => {}
            Ok(Err(broadcast::error::RecvError::Closed)) | Err(_) => return None,
        }
    }
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

// ---------------------------------------------------------------------------
// 1. Hot-folder debounce + sub-second alert
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hot_folder_burst_of_20_writes_is_debounced_into_one_scan_and_alerts_within_1s() {
    let tmp = tempdir().expect("tempdir");
    let downloads = mkdir(&tmp.path().join("Downloads_sim"));
    let mut opts = options(
        "hot",
        tmp.path().join("daemon_data"),
        offline_config(true, false),
    );
    opts.shields.hot_folders = Some(vec![downloads.clone()]);

    let daemon = RunningDaemon::start(opts).await.expect("start daemon");
    let client = IpcClient::connect(daemon.endpoint())
        .await
        .expect("connect");
    let status = client.get_status().await.expect("status");
    assert!(
        status.realtime_shield_active,
        "hot-folder shield must be live"
    );
    assert!(!status.canary_shield_active);
    let mut events = client.subscribe_events();

    // A clean file first: scanned, no alert.
    fs::write(downloads.join("readme.txt"), b"perfectly ordinary notes").expect("clean");

    // Burst: 20 rapid rewrites of the same "download".
    let target = downloads.join("invoice_tool.bin");
    let mut payload = b"downloaded payload v".to_vec();
    payload.extend_from_slice(SYNTHETIC_MARKER);
    for i in 0..20u8 {
        let mut bytes = payload.clone();
        bytes.push(b'0' + (i % 10));
        fs::write(&target, &bytes).expect("burst write");
        std::thread::sleep(Duration::from_millis(2));
    }
    let last_write = Instant::now();

    let alert = wait_for_alert(&mut events, Duration::from_secs(5), |shield, path, _, _| {
        shield == HOT_FOLDER_SHIELD && file_name_of(path) == "invoice_tool.bin"
    })
    .await
    .expect("hot-folder ShieldAlert for the synthetic threat");
    let latency = last_write.elapsed();
    eprintln!("[FC-09 metric] hot-folder alert latency after last burst write: {latency:?}");
    assert!(
        latency < Duration::from_secs(1),
        "alert latency {latency:?} must be < 1 s"
    );
    assert!(
        alert
            .3
            .starts_with("DETECTED Test.Synthetic.FC09.HotFolder"),
        "{}",
        alert.3
    );
    assert_eq!(alert.2, None);

    // Let any straggling events settle, then verify there was no storm.
    tokio::time::sleep(Duration::from_millis(900)).await;
    let stats = daemon.state().shields().hot_folder_stats();
    eprintln!("[FC-09 metric] hot-folder stats after burst: {stats:?}");
    assert_eq!(
        stats.alerts_raised, 1,
        "exactly one alert for the burst: {stats:?}"
    );
    assert_eq!(
        stats.scans_performed, 2,
        "one scan for the clean file + one debounced scan for 20 writes: {stats:?}"
    );
    assert!(stats.events_received >= 20, "{stats:?}");
    assert!(stats.events_coalesced >= 18, "{stats:?}");

    // Re-reading the file (as scanners/indexers do) never triggers a rescan.
    let _ = fs::read(&target).expect("read");
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(
        daemon.state().shields().hot_folder_stats().scans_performed,
        2
    );

    daemon.shutdown().await;
}

// ---------------------------------------------------------------------------
// 2. Anti-feedback-loop exclusions
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hot_folder_never_scans_guard_data_or_decoys() {
    let tmp = tempdir().expect("tempdir");
    let watched = mkdir(&tmp.path().join("Desktop_sim"));
    // The daemon's own data directory lives *inside* the watched folder.
    let data_dir = watched.join("guard_data");
    let mut opts = options("excl", data_dir.clone(), offline_config(true, false));
    opts.shields.hot_folders = Some(vec![watched.clone()]);
    let daemon = RunningDaemon::start(opts).await.expect("start daemon");
    let mut events = daemon.state().subscribe_events();

    let mut marked = b"guard internal file ".to_vec();
    marked.extend_from_slice(SYNTHETIC_MARKER);
    fs::write(data_dir.join("db").join("journal.bin"), &marked).expect("guard file");
    fs::write(watched.join("!00_Payroll_Contracts_s8canary.docx"), &marked).expect("decoy");
    tokio::time::sleep(Duration::from_millis(1200)).await;

    let stats = daemon.state().shields().hot_folder_stats();
    assert_eq!(stats.scans_performed, 0, "{stats:?}");
    assert!(stats.events_excluded >= 2, "{stats:?}");

    // Sanity: an ordinary file in the same folder is still caught.
    fs::write(watched.join("dropper.bin"), &marked).expect("dropper");
    assert!(
        wait_for_alert(&mut events, Duration::from_secs(5), |s, p, _, _| {
            s == HOT_FOLDER_SHIELD && file_name_of(p) == "dropper.bin"
        })
        .await
        .is_some()
    );
    assert_eq!(
        daemon.state().shields().hot_folder_stats().scans_performed,
        1
    );

    daemon.shutdown().await;
}

// ---------------------------------------------------------------------------
// 3. Live toggling via UpdateConfig + decoy lifecycle
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn update_config_toggles_shields_live_and_decoys_are_cleaned_up() {
    let tmp = tempdir().expect("tempdir");
    let hot = mkdir(&tmp.path().join("Downloads_sim"));
    let docs = mkdir(&tmp.path().join("Documents_sim"));
    let pics = mkdir(&tmp.path().join("Pictures_sim"));
    let data_dir = tmp.path().join("daemon_data");
    let manifest = data_dir.join("shields").join("canary_manifest.json");
    fs::write(docs.join("my_thesis.docx"), b"user document").expect("user doc");

    let mut opts = options("toggle", data_dir, offline_config(false, false));
    opts.shields.hot_folders = Some(vec![hot.clone()]);
    opts.shields.canary_dirs = Some(vec![docs.clone(), pics.clone()]);
    let daemon = RunningDaemon::start(opts).await.expect("start daemon");
    let client = IpcClient::connect(daemon.endpoint())
        .await
        .expect("connect");

    let status = client.get_status().await.expect("status");
    assert!(!status.realtime_shield_active && !status.canary_shield_active);
    assert!(decoys_in(&docs).is_empty());

    client
        .update_config(offline_config(true, true))
        .await
        .expect("enable both");
    let status = client.get_status().await.expect("status");
    assert!(
        status.realtime_shield_active,
        "UpdateConfig must start hot folders"
    );
    assert!(
        status.canary_shield_active,
        "UpdateConfig must start canaries"
    );
    for dir in [&docs, &pics] {
        let decoys = decoys_in(dir);
        assert_eq!(decoys.len(), DECOYS_PER_FOLDER, "{decoys:?}");
        for d in &decoys {
            assert!(is_hidden(d), "{} must be hidden", d.display());
            assert!(file_name_of(d).starts_with("!00_"));
        }
    }
    assert!(manifest.exists());
    assert_eq!(daemon.state().shields().deployed_canaries().len(), 8);

    // Disable only the canary shield: decoys removed, user files untouched.
    client
        .update_config(offline_config(true, false))
        .await
        .expect("disable canary");
    let status = client.get_status().await.expect("status");
    assert!(status.realtime_shield_active && !status.canary_shield_active);
    assert!(decoys_in(&docs).is_empty() && decoys_in(&pics).is_empty());
    assert!(!manifest.exists(), "manifest removed after clean disable");
    assert_eq!(
        fs::read(docs.join("my_thesis.docx")).expect("user doc"),
        b"user document"
    );

    client
        .update_config(offline_config(false, true))
        .await
        .expect("disable hot, re-enable canary");
    let status = client.get_status().await.expect("status");
    assert!(!status.realtime_shield_active && status.canary_shield_active);
    assert_eq!(decoys_in(&docs).len(), DECOYS_PER_FOLDER);

    // Daemon shutdown removes decoys as well.
    drop(client);
    daemon.shutdown().await;
    assert!(decoys_in(&docs).is_empty() && decoys_in(&pics).is_empty());
    assert!(!manifest.exists());
}

// ---------------------------------------------------------------------------
// 4. Harmless simulated ransomware is frozen
// ---------------------------------------------------------------------------

/// Helper "ransomware" body. It is a no-op when run as a normal test and only
/// acts when the parent test re-executes this binary with the helper env vars.
/// It overwrites one decoy with pseudo-random bytes, keeps the decoy open, and
/// appends a heartbeat byte every 50 ms so the parent can observe a freeze.
#[test]
fn canary_ransom_helper_child() {
    let Ok(target) = std::env::var(HELPER_TARGET_ENV) else {
        return;
    };
    let Ok(heartbeat) = std::env::var(HELPER_HEARTBEAT_ENV) else {
        return;
    };
    let mut decoy = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&target)
        .expect("open decoy");
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15 ^ u64::from(std::process::id());
    let junk: Vec<u8> = (0..64 * 1024)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state & 0xFF) as u8
        })
        .collect();
    decoy.seek(SeekFrom::Start(0)).expect("seek");
    decoy.write_all(&junk).expect("encrypt decoy");
    decoy.sync_all().expect("flush decoy");

    let mut beat = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&heartbeat)
        .expect("heartbeat");
    for _ in 0..1200 {
        let _ = beat.write_all(b".");
        let _ = beat.flush();
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(decoy);
}

fn heartbeat_len(path: &Path) -> u64 {
    fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn simulated_ransomware_child_is_frozen_alerted_and_terminated() {
    let tmp = tempdir().expect("tempdir");
    let docs = mkdir(&tmp.path().join("Documents_sim"));
    let hb_dir = mkdir(&tmp.path().join("heartbeat"));
    let heartbeat = hb_dir.join("beat.txt");
    let mut opts = options(
        "ransom",
        tmp.path().join("daemon_data"),
        offline_config(false, true),
    );
    opts.shields.canary_dirs = Some(vec![docs.clone()]);
    // Keep the heal path out of this test's timeline.
    opts.shields.canary_heal_delay = Some(Duration::from_secs(600));
    let daemon = RunningDaemon::start(opts).await.expect("start daemon");
    let client = IpcClient::connect(daemon.endpoint())
        .await
        .expect("connect");
    assert!(
        client
            .get_status()
            .await
            .expect("status")
            .canary_shield_active
    );
    let mut events = client.subscribe_events();

    let victim = docs.join(VICTIM_DECOY);
    let original = fs::read(&victim).expect("decoy deployed");

    let exe = std::env::current_exe().expect("current exe");
    let child = Command::new(exe)
        .args([
            "--exact",
            "canary_ransom_helper_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(HELPER_TARGET_ENV, &victim)
        .env(HELPER_HEARTBEAT_ENV, &heartbeat)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn helper child");
    let spawned_at = Instant::now();
    let mut guard = ChildGuard(child);
    let child_pid = guard.0.id();

    let alert = wait_for_alert(&mut events, Duration::from_secs(15), |s, _, pid, action| {
        s == CANARY_SHIELD && pid == Some(child_pid) && action.starts_with("SUSPENDED")
    })
    .await
    .expect("canary shield must freeze the simulated ransomware");
    eprintln!(
        "[FC-09 metric] helper spawn -> SUSPENDED alert: {:?} (includes child process start-up)",
        spawned_at.elapsed()
    );
    assert_eq!(file_name_of(&alert.1), VICTIM_DECOY);
    assert!(alert.3.contains("modified"), "{}", alert.3);

    // The decoy really was "encrypted".
    assert_ne!(fs::read(&victim).expect("read victim"), original);

    // Frozen: the child is alive but its heartbeat no longer grows.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let before = heartbeat_len(&heartbeat);
    tokio::time::sleep(Duration::from_millis(800)).await;
    let after = heartbeat_len(&heartbeat);
    assert_eq!(before, after, "suspended child must not make progress");
    assert!(
        guard.0.try_wait().expect("try_wait").is_none(),
        "child still alive"
    );

    let frozen = daemon.state().frozen_processes();
    assert_eq!(frozen.len(), 1, "{frozen:?}");
    assert_eq!(frozen[0].pid, child_pid);
    assert_eq!(daemon.state().shields().canary_stats().processes_frozen, 1);

    // User decision "terminate": identity-pinned kill of the frozen child.
    let outcome = daemon
        .state()
        .terminate_frozen_process(child_pid, false)
        .await
        .expect("terminate frozen child");
    assert_eq!(outcome.process.pid, child_pid);
    assert!(
        wait_for_alert(&mut events, Duration::from_secs(5), |s, _, pid, action| {
            s == CANARY_SHIELD && pid == Some(child_pid) && action.starts_with("TERMINATED")
        })
        .await
        .is_some()
    );

    let start = Instant::now();
    let status = loop {
        if let Some(st) = guard.0.try_wait().expect("try_wait") {
            break st;
        }
        assert!(start.elapsed() < Duration::from_secs(10), "child must exit");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(status.code(), Some(TERMINATION_EXIT_CODE as i32));
    assert!(daemon.state().frozen_processes().is_empty());

    // Frozen-process API refuses PIDs the shield did not freeze.
    assert!(daemon
        .state()
        .terminate_frozen_process(std::process::id(), false)
        .await
        .is_err());

    drop(client);
    daemon.shutdown().await;
    assert!(decoys_in(&docs).is_empty(), "tampered decoy cleaned up too");
}

// ---------------------------------------------------------------------------
// 5. Self-protection, alert-only deletion and heal
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn guard_never_freezes_itself_and_deleted_decoys_heal() {
    let tmp = tempdir().expect("tempdir");
    let docs = mkdir(&tmp.path().join("Documents_sim"));
    let mut opts = options(
        "self",
        tmp.path().join("daemon_data"),
        offline_config(false, true),
    );
    opts.shields.canary_dirs = Some(vec![docs.clone()]);
    opts.shields.canary_heal_delay = Some(Duration::from_millis(500));
    let daemon = RunningDaemon::start(opts).await.expect("start daemon");
    let mut events = daemon.state().subscribe_events();

    // This very process (the daemon host) tampers with a decoy and keeps it
    // open: Restart Manager reports our own PID, which must be filtered.
    let victim = docs.join(VICTIM_DECOY);
    let mut handle = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&victim)
        .expect("open decoy");
    handle.write_all(b"self-tamper").expect("write");
    handle.sync_all().expect("flush");
    let alert = wait_for_alert(&mut events, Duration::from_secs(10), |s, p, _, _| {
        s == CANARY_SHIELD && file_name_of(p) == VICTIM_DECOY
    })
    .await
    .expect("alert for self-tamper");
    assert_eq!(alert.2, None, "own PID is never attributed or frozen");
    assert!(alert.3.starts_with("ALERT_ONLY"), "{}", alert.3);
    assert!(daemon.state().frozen_processes().is_empty());
    drop(handle);

    // A user deleting a decoy only raises a warning...
    let readme = docs.join("!00_README_Studio0808_Guard_Decoy_s8canary.txt");
    fs::remove_file(&readme).expect("delete decoy");
    let alert = wait_for_alert(&mut events, Duration::from_secs(10), |s, p, _, a| {
        s == CANARY_SHIELD
            && file_name_of(p) == "!00_README_Studio0808_Guard_Decoy_s8canary.txt"
            && a.contains("deleted")
    })
    .await
    .expect("alert for deleted decoy");
    assert!(alert.3.starts_with("ALERT_ONLY"), "{}", alert.3);

    // ...and both tampered decoys are re-deployed after the cool-down.
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(10)
        && daemon.state().shields().canary_stats().redeployed < 2
    {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(daemon.state().shields().canary_stats().redeployed >= 2);
    assert!(readme.exists() && is_hidden(&readme));
    let healed = fs::read(&victim).expect("healed decoy");
    assert!(healed.starts_with(b"PK\x03\x04"), "decoy restored as OOXML");

    // A healed decoy is verified against its new hash: no spurious incident.
    let incidents = daemon.state().shields().canary_stats().incidents;
    tokio::time::sleep(Duration::from_millis(2000)).await;
    assert_eq!(daemon.state().shields().canary_stats().incidents, incidents);

    daemon.shutdown().await;
    assert!(decoys_in(&docs).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deployed_decoys_are_clean_for_the_scan_engine() {
    let tmp = tempdir().expect("tempdir");
    let docs = mkdir(&tmp.path().join("Documents_sim"));
    let mut opts = options(
        "clean",
        tmp.path().join("daemon_data"),
        offline_config(false, true),
    );
    opts.shields.canary_dirs = Some(vec![docs.clone()]);
    let daemon = RunningDaemon::start(opts).await.expect("start daemon");
    for decoy in decoys_in(&docs) {
        let report = daemon.state().scan_engine().scan_file(&decoy);
        assert!(
            matches!(report.verdict, ScanVerdict::Clean),
            "{}: {:?}",
            decoy.display(),
            report.verdict
        );
    }
    daemon.shutdown().await;
}
