// SPDX-License-Identifier: MPL-2.0

//! FC-10 end-to-end integration tests for the Windows Process & Command-Line
//! Behavior Shield hosted by `s8guard-daemon`:
//!
//! 1. Live spawn of a completely harmless helper child carrying a runtime-encoded
//!    UTF-16LE Base64 `-EncodedCommand` argument triggers `ProcessMonitor` ->
//!    `behavior_rules` -> `IpcEvent::ShieldAlert` (`BehaviorShield`, `BHV-002`)
//!    with the decoded plaintext summary over real Windows Named Pipe IPC.
//! 2. Benign child processes emit zero alerts.
//! 3. With `behavior_auto_suspend` enabled, a harmless helper child triggering a
//!    Critical rule is automatically suspended via `suspend_process_verified`
//!    (verified by heartbeat freeze), registered in `FrozenProcessRegistry`, and
//!    cleanly terminated through `terminate_frozen_process`.
//! 4. `IpcRequest::UpdateConfig` toggles `behavior_shield_enabled` live.
//!
//! Red Line 5: NO live malware, NO real shadow copy deletion, NO network downloads,
//! and NO real `powershell.exe` execution of attack strings. The spawned child is
//! this test executable itself running a harmless sleep/heartbeat loop.

#![cfg(windows)]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use s8guard_core::RULE_BHV_002;
use s8guard_daemon::{DaemonOptions, IpcClient, RunningDaemon, ShieldOptions, BEHAVIOR_SHIELD};
use s8guard_pal_win::TERMINATION_EXIT_CODE;
use s8guard_types::{AppConfig, IpcEvent};
use tempfile::tempdir;
use tokio::sync::{broadcast, Mutex as AsyncMutex};
use uuid::Uuid;

/// Global OS process-table E2E lock: `BehaviorShield` monitors host-wide process
/// spawns (`TH32CS_SNAPPROCESS`), so parallel `RunningDaemon` instances in the
/// same test binary (especially one with `behavior_auto_suspend = true`) would
/// otherwise observe and suspend each other's helper children.
static GLOBAL_PROC_TABLE_TEST_LOCK: AsyncMutex<()> = AsyncMutex::const_new(());

const HELPER_HEARTBEAT_ENV: &str = "S8GUARD_FC10_HELPER_HEARTBEAT";
const HELPER_SLEEP_MS_ENV: &str = "S8GUARD_FC10_HELPER_SLEEP_MS";

fn endpoint(tag: &str) -> String {
    format!(r"\\.\pipe\s8guard-test-fc10-{tag}-{}", Uuid::new_v4())
}

fn behavior_config(enabled: bool) -> AppConfig {
    AppConfig {
        offline_mode: true,
        realtime_hot_folders_enabled: false,
        canary_shield_enabled: false,
        behavior_shield_enabled: enabled,
        ..AppConfig::default()
    }
}

fn encode_utf16le_b64(text: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bytes = Vec::with_capacity(text.len() * 2);
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Constructs the simulated PowerShell IEX cradle test string at runtime so no
/// static suspicious script literal exists in the test binary (Red Line 5).
fn runtime_encoded_test_payload() -> String {
    let script = [
        "IEX (New-Object ",
        "Net.WebClient).",
        "DownloadString('http://127.0.0.1/fc10-harmless-test')",
    ]
    .concat();
    encode_utf16le_b64(&script)
}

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

fn heartbeat_len(path: &Path) -> u64 {
    fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

/// Harmless helper child body. Acts as a no-op during normal `cargo test` runs
/// and only writes periodic heartbeat dots when invoked by the E2E tests below.
#[test]
fn behavior_shield_helper_child() {
    let Ok(heartbeat) = std::env::var(HELPER_HEARTBEAT_ENV) else {
        return;
    };
    let sleep_ms: u64 = std::env::var(HELPER_SLEEP_MS_ENV)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(15_000);
    let mut beat = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&heartbeat)
        .expect("open heartbeat");
    let started = Instant::now();
    while started.elapsed() < Duration::from_millis(sleep_ms) {
        let _ = beat.write_all(b".");
        let _ = beat.flush();
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_child_with_encoded_command_triggers_behavior_shield_alert_and_benign_child_is_clean()
{
    let _serial = GLOBAL_PROC_TABLE_TEST_LOCK.lock().await;
    let tmp = tempdir().expect("tempdir");
    let hb_alert = tmp.path().join("hb_alert.txt");
    let hb_benign = tmp.path().join("hb_benign.txt");

    let mut opts = DaemonOptions::new(tmp.path().join("daemon_data"));
    opts.ipc_endpoint = endpoint("alert");
    opts.initial_config = Some(behavior_config(true));
    opts.shields = ShieldOptions {
        behavior_poll_interval: Some(Duration::from_millis(40)),
        behavior_auto_suspend: Some(false),
        ..ShieldOptions::default()
    };

    let daemon = RunningDaemon::start(opts).await.expect("start daemon");
    assert!(
        daemon.state().shields().status().behavior_active,
        "behavior shield must be active"
    );

    let client = IpcClient::connect(daemon.endpoint())
        .await
        .expect("connect IPC");
    let mut events = client.subscribe_events();

    let exe = std::env::current_exe().expect("current exe");

    // 1. Spawn a completely benign helper child first: must NOT alert.
    let benign_child = Command::new(&exe)
        .args([
            "--exact",
            "behavior_shield_helper_child",
            "--nocapture",
            "--test-threads=1",
            "--",
            "Get-ChildItem",
            "C:\\Projects",
        ])
        .env(HELPER_HEARTBEAT_ENV, &hb_benign)
        .env(HELPER_SLEEP_MS_ENV, "800")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn benign child");
    let benign_guard = ChildGuard(benign_child);
    let benign_pid = benign_guard.0.id();

    let unexpected = wait_for_alert(&mut events, Duration::from_millis(600), |s, _, pid, _| {
        s == BEHAVIOR_SHIELD && pid == Some(benign_pid)
    })
    .await;
    assert!(
        unexpected.is_none(),
        "benign child must not trigger behavior alert: {unexpected:?}"
    );
    drop(benign_guard);

    // 2. Spawn a harmless helper child carrying a simulated -EncodedCommand flag.
    let encoded_payload = runtime_encoded_test_payload();
    let spawned_at = Instant::now();
    let suspicious_child = Command::new(&exe)
        .args([
            "--exact",
            "behavior_shield_helper_child",
            "--nocapture",
            "--test-threads=1",
            "--",
            "-NoP",
            "-W",
            "Hidden",
            "-Enc",
            &encoded_payload,
        ])
        .env(HELPER_HEARTBEAT_ENV, &hb_alert)
        .env(HELPER_SLEEP_MS_ENV, "8000")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn test child");
    let child_guard = ChildGuard(suspicious_child);
    let child_pid = child_guard.0.id();

    let alert = wait_for_alert(&mut events, Duration::from_secs(10), |s, _, pid, _| {
        s == BEHAVIOR_SHIELD && pid == Some(child_pid)
    })
    .await
    .expect("behavior shield must emit ShieldAlert for encoded command child");
    eprintln!(
        "[FC-10 metric] child spawn -> BehaviorShield ALERT_ONLY latency: {:?}",
        spawned_at.elapsed()
    );

    assert_eq!(alert.0, BEHAVIOR_SHIELD);
    assert_eq!(alert.2, Some(child_pid));
    assert!(alert.3.starts_with("ALERT_ONLY"), "{}", alert.3);
    assert!(alert.3.contains(RULE_BHV_002), "{}", alert.3);
    assert!(alert.3.contains("decoded="), "{}", alert.3);
    assert!(
        alert.3.contains("fc10-harmless-test"),
        "alert must include decoded plaintext summary: {}",
        alert.3
    );

    let stats = daemon.state().shields().behavior_stats();
    assert!(stats.alerts_raised >= 1, "{stats:?}");
    assert!(stats.decoded_commands >= 1, "{stats:?}");
    assert_eq!(stats.processes_frozen, 0, "{stats:?}");

    drop(child_guard);
    drop(client);
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn critical_behavior_hit_auto_suspends_and_terminates_via_frozen_registry() {
    let _serial = GLOBAL_PROC_TABLE_TEST_LOCK.lock().await;
    let tmp = tempdir().expect("tempdir");
    let hb = tmp.path().join("hb_freeze.txt");

    let mut opts = DaemonOptions::new(tmp.path().join("daemon_data"));
    opts.ipc_endpoint = endpoint("freeze");
    opts.initial_config = Some(behavior_config(true));
    opts.shields = ShieldOptions {
        behavior_poll_interval: Some(Duration::from_millis(40)),
        behavior_auto_suspend: Some(true),
        ..ShieldOptions::default()
    };

    let daemon = RunningDaemon::start(opts).await.expect("start daemon");
    let client = IpcClient::connect(daemon.endpoint())
        .await
        .expect("connect IPC");
    let mut events = client.subscribe_events();

    let exe = std::env::current_exe().expect("current exe");
    let encoded_payload = runtime_encoded_test_payload();
    let spawned_at = Instant::now();
    let child = Command::new(&exe)
        .args([
            "--exact",
            "behavior_shield_helper_child",
            "--nocapture",
            "--test-threads=1",
            "--",
            "-NoP",
            "-W",
            "Hidden",
            "-Enc",
            &encoded_payload,
        ])
        .env(HELPER_HEARTBEAT_ENV, &hb)
        .env(HELPER_SLEEP_MS_ENV, "20000")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn freeze test child");
    let mut guard = ChildGuard(child);
    let child_pid = guard.0.id();

    let alert = wait_for_alert(&mut events, Duration::from_secs(10), |s, _, pid, action| {
        s == BEHAVIOR_SHIELD && pid == Some(child_pid) && action.starts_with("SUSPENDED")
    })
    .await
    .expect("behavior shield must suspend critical child when auto-suspend is enabled");
    eprintln!(
        "[FC-10 metric] child spawn -> BehaviorShield SUSPENDED latency: {:?}",
        spawned_at.elapsed()
    );
    assert!(alert.3.contains(RULE_BHV_002), "{}", alert.3);
    assert!(alert.3.contains("decoded="), "{}", alert.3);

    // Verify child really stopped making progress (heartbeat frozen).
    tokio::time::sleep(Duration::from_millis(250)).await;
    let before = heartbeat_len(&hb);
    tokio::time::sleep(Duration::from_millis(700)).await;
    let after = heartbeat_len(&hb);
    assert_eq!(before, after, "frozen child must not advance heartbeat");
    assert!(
        guard.0.try_wait().expect("try_wait").is_none(),
        "frozen child must still be alive awaiting user decision"
    );

    let frozen = daemon.state().frozen_processes();
    assert!(
        frozen.iter().any(|p| p.pid == child_pid),
        "frozen registry must track child_pid: {frozen:?}"
    );
    assert_eq!(
        daemon.state().shields().behavior_stats().processes_frozen,
        1
    );

    // Terminate cleanly through shared FrozenProcessRegistry API.
    let outcome = daemon
        .state()
        .terminate_frozen_process(child_pid, false)
        .await
        .expect("terminate frozen child");
    assert_eq!(outcome.process.pid, child_pid);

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

    drop(client);
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn update_config_toggles_behavior_shield_live() {
    let _serial = GLOBAL_PROC_TABLE_TEST_LOCK.lock().await;
    let tmp = tempdir().expect("tempdir");
    let mut opts = DaemonOptions::new(tmp.path().join("daemon_data"));
    opts.ipc_endpoint = endpoint("toggle");
    opts.initial_config = Some(behavior_config(false));
    opts.shields.behavior_poll_interval = Some(Duration::from_millis(50));

    let daemon = RunningDaemon::start(opts).await.expect("start daemon");
    let client = IpcClient::connect(daemon.endpoint())
        .await
        .expect("connect IPC");

    assert!(!daemon.state().shields().status().behavior_active);

    client
        .update_config(behavior_config(true))
        .await
        .expect("enable behavior shield");
    assert!(daemon.state().shields().status().behavior_active);

    client
        .update_config(behavior_config(false))
        .await
        .expect("disable behavior shield");
    assert!(!daemon.state().shields().status().behavior_active);

    drop(client);
    daemon.shutdown().await;
}
