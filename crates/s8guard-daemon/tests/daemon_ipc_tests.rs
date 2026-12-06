// SPDX-License-Identifier: MPL-2.0

//! End-to-end integration tests for `s8guard-daemon` (`FC-07`):
//! 1. Real Windows Named Pipe (or Unix socket) client <-> server E2E:
//!    `GetStatus`, `StartScan`, live `ScanProgress` / `ThreatDetected` / `ScanCompleted`
//!    broadcast events, plus Red Line 5 XOR-assembled RAM EICAR verification.
//! 2. Oversized 1.5 MiB payload DoS defense (both newline-terminated and
//!    no-newline streams) while legitimate clients remain unaffected.
//! 3. Graceful daemon shutdown cancelling an in-flight scan job cleanly.
//! 4. Interactive `CancelScan { job_id }` RPC cancellation.
//! 5. Quarantine lifecycle (`QuarantineFile` / `ListQuarantine` / `RestoreQuarantine`
//!    / `DeleteQuarantine`) + `GetConfig` / `UpdateConfig` atomic persistence +
//!    `offline_mode` hard block.
//! 6. Online Ed25519 signed bundle update & zero-downtime hot reload via
//!    `CheckAndApplyUpdates` and background auto-update scheduler (plus offline skip).
//! 7. Live `s8guard-daemon --console` child process smoke test over real Named Pipe.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use rand_core::OsRng;
use s8guard_core::hash_bytes;
use s8guard_daemon::{DaemonOptions, IpcClient, RunningDaemon};
use s8guard_pal::{PlatformSecurity, SignatureTrust, StdTestPlatform};
use s8guard_types::{
    AppConfig, DetectionSource, IpcEvent, IpcResponse, S8Error, ScanType, ScanVerdict,
    IPC_PAYLOAD_LIMIT_ERROR, MAX_IPC_MESSAGE_BYTES,
};
use s8guard_updater::{pack_and_sign_bundle, PackBundleRequest};
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use uuid::Uuid;

/// Standard 68-byte EICAR test vector XOR-obfuscated with `0x55` (Red Line 5:
/// never store continuous plaintext EICAR in source code).
const EICAR_XOR_55: [u8; 68] = [
    0x0D, 0x60, 0x1A, 0x74, 0x05, 0x70, 0x15, 0x14, 0x05, 0x0E, 0x61, 0x09, 0x05, 0x0F, 0x0D, 0x60,
    0x61, 0x7D, 0x05, 0x0B, 0x7C, 0x62, 0x16, 0x16, 0x7C, 0x62, 0x28, 0x71, 0x10, 0x1C, 0x16, 0x14,
    0x07, 0x78, 0x06, 0x01, 0x14, 0x1B, 0x11, 0x14, 0x07, 0x11, 0x78, 0x14, 0x1B, 0x01, 0x1C, 0x03,
    0x1C, 0x07, 0x00, 0x06, 0x78, 0x01, 0x10, 0x06, 0x01, 0x78, 0x13, 0x1C, 0x19, 0x10, 0x74, 0x71,
    0x1D, 0x7E, 0x1D, 0x7F,
];

fn assemble_eicar_in_ram() -> Vec<u8> {
    EICAR_XOR_55.iter().map(|&b| b ^ 0x55).collect()
}

fn unique_test_endpoint(tag: &str, tmp: &Path) -> String {
    let id = Uuid::new_v4();
    #[cfg(windows)]
    {
        let _ = tmp;
        format!(r"\\.\pipe\s8guard-test-{tag}-{id}")
    }
    #[cfg(not(windows))]
    {
        tmp.join(format!("s8guard-test-{tag}-{id}.sock"))
            .display()
            .to_string()
    }
}

/// Deterministic Defender-safe synthetic marker matched by our test YARA rule.
const SYNTHETIC_THREAT_MARKER: &[u8] = b"STUDIO0808_GUARD_FC07_SYNTHETIC_IPC_TEST_MARKER_99173";

const SYNTHETIC_TEST_YARA: &str = r#"
rule S8_FC07_Synthetic_IPC_Test_Threat {
    meta:
        threat_name = "Test.Synthetic.FC07.IpcMarker"
        severity = "high"
        description = "Harmless synthetic marker for FC-07 IPC integration tests"
    strings:
        $marker = "STUDIO0808_GUARD_FC07_SYNTHETIC_IPC_TEST_MARKER_99173"
    condition:
        $marker
}
"#;

/// PlatformSecurity wrapper that sleeps slightly on every `open_safe_readonly`
/// so cancellation & graceful shutdown tests can reliably intercept active scans.
struct SlowTestPlatform {
    inner: StdTestPlatform,
    delay: Duration,
}

impl SlowTestPlatform {
    fn new(delay: Duration) -> Self {
        Self {
            inner: StdTestPlatform::default(),
            delay,
        }
    }
}

impl PlatformSecurity for SlowTestPlatform {
    fn is_reparse_or_symlink(&self, path: &Path) -> Result<bool, S8Error> {
        self.inner.is_reparse_or_symlink(path)
    }

    fn open_safe_readonly(&self, path: &Path) -> Result<File, S8Error> {
        std::thread::sleep(self.delay);
        self.inner.open_safe_readonly(path)
    }

    fn verify_code_signature(&self, path: &Path) -> Result<SignatureTrust, S8Error> {
        self.inner.verify_code_signature(path)
    }

    fn safe_extract_and_delete(&self, target_path: &Path) -> Result<Vec<u8>, S8Error> {
        self.inner.safe_extract_and_delete(target_path)
    }

    fn safe_restore_file(&self, dest_path: &Path, plaintext_bytes: &[u8]) -> Result<(), S8Error> {
        self.inner.safe_restore_file(dest_path, plaintext_bytes)
    }

    fn suspend_process(&self, pid: u32) -> Result<(), S8Error> {
        self.inner.suspend_process(pid)
    }

    fn terminate_process(&self, pid: u32) -> Result<(), S8Error> {
        self.inner.terminate_process(pid)
    }
}

#[tokio::test]
async fn e2e_named_pipe_status_and_scan_streams_progress_threat_and_completion() {
    let tmp = tempdir().expect("tempdir");
    let data_dir = tmp.path().join("daemon_data");
    let scan_dir = tmp.path().join("scan_target");
    fs::create_dir_all(&scan_dir).expect("create scan_dir");

    // Populate clean files and a harmless synthetic threat sample.
    fs::write(scan_dir.join("clean_1.txt"), b"hello studio0808 guard").expect("write clean_1");
    fs::write(scan_dir.join("clean_2.txt"), b"benign document bytes").expect("write clean_2");
    let threat_path = scan_dir.join("synthetic_threat.bin");
    fs::write(&threat_path, SYNTHETIC_THREAT_MARKER).expect("write synthetic threat");

    let endpoint = unique_test_endpoint("e2e", tmp.path());
    let mut opts = DaemonOptions::new(&data_dir);
    opts.ipc_endpoint = endpoint.clone();
    opts.extra_yara_sources = vec![(
        "test/synthetic_fc07.yar".to_string(),
        SYNTHETIC_TEST_YARA.to_string(),
    )];
    opts.initial_config = Some(AppConfig {
        offline_mode: true,
        ..AppConfig::default()
    });

    let daemon = RunningDaemon::start(opts).await.expect("start daemon");

    // Red Line 5 verification: dynamically assemble EICAR solely in RAM and
    // confirm the daemon's active ScanEngine detects it via built-in YARA-X
    // without touching disk or risking host Defender interference.
    let eicar_ram = assemble_eicar_in_ram();
    let eicar_report = daemon
        .state()
        .scan_engine()
        .scan_bytes(&eicar_ram, "eicar_ram_probe.com");
    assert!(
        matches!(
            eicar_report.verdict,
            ScanVerdict::Malicious {
                source: DetectionSource::YaraRule { .. },
                ..
            }
        ),
        "expected RAM EICAR to match built-in YARA rule, got {:?}",
        eicar_report.verdict
    );

    // Connect real IPC client over Windows Named Pipe (or Unix socket).
    let client = IpcClient::connect(&endpoint).await.expect("connect client");

    let status = client.get_status().await.expect("GetStatus");
    assert_eq!(status.version, env!("CARGO_PKG_VERSION"));
    assert_eq!(status.db_version, 0);
    assert!(status.offline_mode);
    assert_eq!(status.active_scan_jobs, 0);

    // Subscribe to events BEFORE starting scan so no early event is missed.
    let mut events = client.subscribe_events();
    let job_id = client
        .start_scan(vec![scan_dir.clone()], ScanType::Custom)
        .await
        .expect("StartScan");

    let mut progress_count = 0usize;
    let mut threat_events = Vec::new();
    let mut completed_summary = None;

    let collect_result = tokio::time::timeout(Duration::from_secs(15), async {
        while let Ok(ev) = events.recv().await {
            match ev {
                IpcEvent::ScanProgress {
                    job_id: ev_job,
                    scanned_files,
                    ..
                } if ev_job == job_id => {
                    assert!(scanned_files >= 1);
                    progress_count += 1;
                }
                IpcEvent::ThreatDetected {
                    job_id: Some(ev_job),
                    report,
                } if ev_job == job_id => {
                    threat_events.push(report);
                }
                IpcEvent::ScanCompleted { summary } if summary.job_id == job_id => {
                    completed_summary = Some(summary);
                    break;
                }
                _ => {}
            }
        }
    })
    .await;

    assert!(collect_result.is_ok(), "timed out waiting for scan events");
    assert!(
        progress_count >= 3,
        "expected >= 3 ScanProgress events, got {progress_count}"
    );
    assert_eq!(
        threat_events.len(),
        1,
        "expected exactly 1 ThreatDetected event, got {threat_events:?}"
    );
    assert!(matches!(
        &threat_events[0].verdict,
        ScanVerdict::Malicious {
            threat_name,
            source: DetectionSource::YaraRule { .. },
            ..
        } if threat_name == "Test.Synthetic.FC07.IpcMarker"
    ));

    let summary = completed_summary.expect("ScanCompleted summary");
    assert_eq!(summary.job_id, job_id);
    assert_eq!(summary.scan_type, ScanType::Custom);
    assert_eq!(summary.scanned_files, 3);
    assert_eq!(summary.threats_found, 1);
    assert!(!summary.cancelled);

    daemon.shutdown().await;
}

#[tokio::test]
async fn oversized_1_5mb_payload_is_rejected_without_disrupting_legitimate_clients() {
    let tmp = tempdir().expect("tempdir");
    let endpoint = unique_test_endpoint("dos", tmp.path());

    let mut opts = DaemonOptions::new(tmp.path().join("daemon_data"));
    opts.ipc_endpoint = endpoint.clone();
    opts.initial_config = Some(AppConfig {
        offline_mode: true,
        ..AppConfig::default()
    });
    let daemon = RunningDaemon::start(opts).await.expect("start daemon");

    // Pre-connect a legitimate client BEFORE the oversized attack begins.
    let pre_client = IpcClient::connect(&endpoint)
        .await
        .expect("pre-connected legitimate client");
    assert!(pre_client.get_status().await.is_ok());

    // Attack 1: 1.5 MiB garbage WITH trailing newline.
    let attack_len = MAX_IPC_MESSAGE_BYTES + 512 * 1024;
    {
        #[cfg(windows)]
        let raw_stream = tokio::net::windows::named_pipe::ClientOptions::new()
            .open(&endpoint)
            .expect("open raw attacker pipe");
        #[cfg(not(windows))]
        let raw_stream = tokio::net::UnixStream::connect(&endpoint)
            .await
            .expect("open raw attacker socket");

        let (read_half, mut write_half) = tokio::io::split(raw_stream);
        let mut reader = BufReader::new(read_half);

        // Write 1.5 MiB in chunks; server may close the pipe early once it
        // detects > 1 MiB, so BrokenPipe during write is expected and safe.
        let chunk = vec![b'A'; 64 * 1024];
        let mut written = 0usize;
        while written < attack_len {
            let to_send = (attack_len - written).min(chunk.len());
            if write_half.write_all(&chunk[..to_send]).await.is_err() {
                break;
            }
            written += to_send;
        }
        let _ = write_half.write_all(b"\n").await;
        let _ = write_half.flush().await;

        let mut resp_line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut resp_line))
            .await
            .expect("server must respond promptly to oversized frame")
            .expect("read error response");
        assert!(n > 0, "server must send an Error frame before closing");

        let resp = IpcResponse::from_ndjson_line(&resp_line).expect("decode IpcResponse");
        assert_eq!(
            resp,
            IpcResponse::Error {
                message: IPC_PAYLOAD_LIMIT_ERROR.to_string(),
            }
        );
    }

    // Attack 2: 1.5 MiB garbage WITHOUT any newline (infinite-line OOM attempt).
    {
        #[cfg(windows)]
        let raw_stream = tokio::net::windows::named_pipe::ClientOptions::new()
            .open(&endpoint)
            .expect("open second raw attacker pipe");
        #[cfg(not(windows))]
        let raw_stream = tokio::net::UnixStream::connect(&endpoint)
            .await
            .expect("open second raw attacker socket");

        let (read_half, mut write_half) = tokio::io::split(raw_stream);
        let mut reader = BufReader::new(read_half);

        let chunk = vec![b'B'; 64 * 1024];
        let mut written = 0usize;
        while written < attack_len {
            let to_send = (attack_len - written).min(chunk.len());
            if write_half.write_all(&chunk[..to_send]).await.is_err() {
                break;
            }
            written += to_send;
        }

        let mut resp_line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut resp_line))
            .await
            .expect("server must reject no-newline >1MB stream without waiting for EOF")
            .expect("read error response");
        assert!(n > 0);
        let resp = IpcResponse::from_ndjson_line(&resp_line).expect("decode IpcResponse");
        assert_eq!(
            resp,
            IpcResponse::Error {
                message: IPC_PAYLOAD_LIMIT_ERROR.to_string(),
            }
        );
    }

    // Both the pre-connected client and a brand-new client MUST continue working cleanly.
    let status_existing = pre_client
        .get_status()
        .await
        .expect("pre-connected client still healthy");
    assert_eq!(status_existing.active_scan_jobs, 0);

    let new_client = IpcClient::connect(&endpoint)
        .await
        .expect("new legitimate client after DoS attempt");
    let status_new = new_client
        .get_status()
        .await
        .expect("new client GetStatus healthy");
    assert_eq!(status_new.version, env!("CARGO_PKG_VERSION"));

    daemon.shutdown().await;
}

#[tokio::test]
async fn graceful_shutdown_cancels_in_flight_scan_and_drains_promptly() {
    let tmp = tempdir().expect("tempdir");
    let scan_dir = tmp.path().join("many_files");
    fs::create_dir_all(&scan_dir).expect("create scan_dir");
    for i in 0..60 {
        fs::write(
            scan_dir.join(format!("sample_{i:03}.txt")),
            format!("payload {i}"),
        )
        .expect("write sample");
    }

    let endpoint = unique_test_endpoint("shutdown", tmp.path());
    let mut opts = DaemonOptions::new(tmp.path().join("daemon_data"));
    opts.ipc_endpoint = endpoint.clone();
    opts.pal = Some(Arc::new(SlowTestPlatform::new(Duration::from_millis(40))));
    opts.scan_worker_threads = Some(1);
    opts.initial_config = Some(AppConfig {
        offline_mode: true,
        ..AppConfig::default()
    });

    let daemon = RunningDaemon::start(opts).await.expect("start daemon");
    let client = IpcClient::connect(&endpoint).await.expect("connect");
    let mut events = client.subscribe_events();

    let job_id = client
        .start_scan(vec![scan_dir], ScanType::Custom)
        .await
        .expect("StartScan");

    // Wait for the first progress event to prove the scan is actively running.
    let first_progress = tokio::time::timeout(Duration::from_secs(5), async {
        while let Ok(ev) = events.recv().await {
            if matches!(ev, IpcEvent::ScanProgress { job_id: id, .. } if id == job_id) {
                return true;
            }
        }
        false
    })
    .await
    .expect("timeout waiting for initial ScanProgress");
    assert!(first_progress, "expected ScanProgress before shutdown");

    // Trigger graceful shutdown while ~59 files remain (~2.3s if uncancelled).
    let shutdown_started = Instant::now();
    let state_ref = Arc::clone(daemon.state());
    daemon.shutdown().await;
    let elapsed = shutdown_started.elapsed();

    assert!(
        elapsed < Duration::from_secs(2),
        "graceful shutdown took too long ({elapsed:?}); scan was not cancelled promptly"
    );
    assert_eq!(
        state_ref.jobs().active_count(),
        0,
        "all active scan jobs must be drained on shutdown"
    );

    // Check that the client observed `ScanCompleted { cancelled: true }`.
    let mut saw_cancelled_completion = false;
    while let Ok(ev) = events.try_recv() {
        if let IpcEvent::ScanCompleted { summary } = ev {
            if summary.job_id == job_id {
                assert!(summary.cancelled, "summary must report cancelled = true");
                assert!(
                    summary.scanned_files < 60,
                    "cancelled scan should stop well before all 60 files (scanned {})",
                    summary.scanned_files
                );
                saw_cancelled_completion = true;
            }
        }
    }
    assert!(
        saw_cancelled_completion,
        "client should observe ScanCompleted(cancelled=true) before pipe closes"
    );
}

#[tokio::test]
async fn interactive_cancel_scan_rpc_stops_running_job() {
    let tmp = tempdir().expect("tempdir");
    let scan_dir = tmp.path().join("cancel_target");
    fs::create_dir_all(&scan_dir).expect("create scan_dir");
    for i in 0..50 {
        fs::write(scan_dir.join(format!("f_{i:02}.txt")), b"content").expect("write");
    }

    let endpoint = unique_test_endpoint("cancel", tmp.path());
    let mut opts = DaemonOptions::new(tmp.path().join("daemon_data"));
    opts.ipc_endpoint = endpoint.clone();
    opts.pal = Some(Arc::new(SlowTestPlatform::new(Duration::from_millis(35))));
    opts.scan_worker_threads = Some(1);
    opts.initial_config = Some(AppConfig {
        offline_mode: true,
        ..AppConfig::default()
    });

    let daemon = RunningDaemon::start(opts).await.expect("start daemon");
    let client = IpcClient::connect(&endpoint).await.expect("connect");
    let mut events = client.subscribe_events();

    // Cancelling a nonexistent job returns `cancelled = false` cleanly.
    assert!(!client
        .cancel_scan(Uuid::new_v4())
        .await
        .expect("cancel unknown job"));

    let job_id = client
        .start_scan(vec![scan_dir], ScanType::Custom)
        .await
        .expect("StartScan");

    // Wait for first progress, then cancel via RPC.
    let saw_progress = tokio::time::timeout(Duration::from_secs(5), async {
        while let Ok(ev) = events.recv().await {
            if matches!(ev, IpcEvent::ScanProgress { job_id: id, .. } if id == job_id) {
                return true;
            }
        }
        false
    })
    .await
    .expect("wait progress");
    assert!(saw_progress);

    let cancelled = client.cancel_scan(job_id).await.expect("CancelScan");
    assert!(cancelled, "active scan job must report cancelled=true");

    let summary = tokio::time::timeout(Duration::from_secs(5), async {
        while let Ok(ev) = events.recv().await {
            if let IpcEvent::ScanCompleted { summary } = ev {
                if summary.job_id == job_id {
                    return summary;
                }
            }
        }
        panic!("event stream closed before ScanCompleted");
    })
    .await
    .expect("timeout waiting for cancelled ScanCompleted");

    assert!(summary.cancelled);
    assert!(summary.scanned_files < 50);

    daemon.shutdown().await;
}

#[tokio::test]
async fn quarantine_and_config_lifecycle_plus_offline_update_block() {
    let tmp = tempdir().expect("tempdir");
    let data_dir = tmp.path().join("daemon_data");
    let sample_path = tmp.path().join("suspect.bin");
    let sample_bytes = b"quarantine-roundtrip-bytes-fc07";
    fs::write(&sample_path, sample_bytes).expect("write suspect");

    let endpoint = unique_test_endpoint("qcfg", tmp.path());
    let mut opts = DaemonOptions::new(&data_dir);
    opts.ipc_endpoint = endpoint.clone();
    let daemon = RunningDaemon::start(opts).await.expect("start daemon");
    let client = IpcClient::connect(&endpoint).await.expect("connect");

    // 1. Config get/update validation & persistence.
    let mut cfg = client.get_config().await.expect("GetConfig");
    assert!(!cfg.offline_mode);

    // Invalid config must be rejected without mutating active config.
    let bad_cfg = AppConfig {
        max_archive_depth: 99,
        ..cfg.clone()
    };
    assert!(client.update_config(bad_cfg).await.is_err());

    // Valid update switches to offline_mode = true and persists to disk.
    cfg.offline_mode = true;
    cfg.heuristic_sensitivity = 1;
    client
        .update_config(cfg.clone())
        .await
        .expect("UpdateConfig");
    assert_eq!(
        client.get_config().await.expect("GetConfig after update"),
        cfg
    );
    assert!(client.get_status().await.expect("GetStatus").offline_mode);

    // Manual update while offline MUST be blocked (Red Line 4).
    let update_err = client
        .check_and_apply_updates()
        .await
        .expect_err("offline_mode must block online update");
    assert!(
        update_err.to_string().contains("offline_mode"),
        "unexpected error: {update_err}"
    );

    // 2. Quarantine -> List -> Restore -> Quarantine -> Delete lifecycle.
    assert!(client
        .list_quarantine()
        .await
        .expect("list empty")
        .is_empty());

    let entry = client
        .quarantine_file(sample_path.clone(), "Test.Quarantine.FC07")
        .await
        .expect("QuarantineFile");
    assert!(
        !sample_path.exists(),
        "original file must be removed after quarantine"
    );

    let entries = client.list_quarantine().await.expect("ListQuarantine");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].id, entry.id);

    let restored = client
        .restore_quarantine(entry.id)
        .await
        .expect("RestoreQuarantine");
    assert_eq!(restored, sample_path);
    assert_eq!(fs::read(&sample_path).expect("read restored"), sample_bytes);
    assert!(client
        .list_quarantine()
        .await
        .expect("list after restore")
        .is_empty());

    let entry2 = client
        .quarantine_file(sample_path.clone(), "Test.Quarantine.Delete")
        .await
        .expect("second QuarantineFile");
    client
        .delete_quarantine(entry2.id)
        .await
        .expect("DeleteQuarantine");
    assert!(client
        .list_quarantine()
        .await
        .expect("list after delete")
        .is_empty());

    daemon.shutdown().await;
}

#[tokio::test]
async fn signed_online_update_hot_reload_and_scheduler_respect_offline_mode() {
    let tmp = tempdir().expect("tempdir");
    let mut seed = [0u8; 32];
    rand_core::RngCore::fill_bytes(&mut OsRng, &mut seed);
    let signing_key = SigningKey::from_bytes(&seed);
    let verifying_key = signing_key.verifying_key();

    // Create a harmless target file whose SHA-256 will be listed ONLY in the v2026120401 update.
    let target_dir = tmp.path().join("targets");
    fs::create_dir_all(&target_dir).expect("create targets");
    let payload = b"FC07_HOT_RELOAD_TARGET_PAYLOAD_20261204";
    let target_file = target_dir.join("target.dat");
    fs::write(&target_file, payload).expect("write target");
    let target_sha = hash_bytes(payload).to_hex();

    let hashes_txt = tmp.path().join("hashes.txt");
    fs::write(
        &hashes_txt,
        format!("{target_sha}|Test.HotReload.FC07|critical\n"),
    )
    .expect("write hashes.txt");

    // Bind an ephemeral loopback port so we know the exact URL to sign into `manifest.json`.
    let srv_listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback HTTP server");
    srv_listener
        .set_nonblocking(true)
        .expect("set_nonblocking on HTTP listener");
    let actual_base = format!("http://{}", srv_listener.local_addr().expect("local_addr"));
    let bundle_name = "s8db-v2026120401.bundle.zst";

    let dist_dir = tmp.path().join("dist");
    let packed = pack_and_sign_bundle(
        &PackBundleRequest {
            db_version: 2026120401,
            hashes_path: Some(hashes_txt),
            yara_dir: None,
            whitelist_path: None,
            bundle_url_base: actual_base.clone(),
            min_app_version: "0.1.0".to_string(),
            latest_app_version: "0.1.0".to_string(),
            app_download_url: "https://updates.studio0808.dev/guard/app.msi".to_string(),
            app_installer_sha256: None,
            release_notes: Some("FC-07 hot reload test".to_string()),
        },
        &signing_key,
        &dist_dir,
    )
    .expect("pack_and_sign_bundle");

    let manifest_bytes = fs::read(&packed.manifest_path).expect("manifest");
    let sig_bytes = fs::read(&packed.signature_path).expect("sig");
    let bundle_bytes = fs::read(&packed.bundle_path).expect("bundle");

    let stop_srv = Arc::new(AtomicBool::new(false));
    let stop_srv_bg = Arc::clone(&stop_srv);
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    let srv_handle = std::thread::spawn(move || {
        while !stop_srv_bg.load(Ordering::Acquire) {
            match srv_listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    if n == 0 {
                        continue;
                    }
                    hits_bg.fetch_add(1, Ordering::AcqRel);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let body: Option<&[u8]> = match path {
                        "/manifest.json" => Some(&manifest_bytes),
                        "/manifest.json.sig" => Some(&sig_bytes),
                        p if p == format!("/{bundle_name}") => Some(&bundle_bytes),
                        _ => None,
                    };
                    if let Some(b) = body {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            b.len()
                        );
                        let _ = stream.write_all(hdr.as_bytes());
                        let _ = stream.write_all(b);
                    } else {
                        let _ = stream
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
                    }
                    let _ = stream.flush();
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    // Part A: Start daemon in offline_mode with 1s scheduler tick -> ZERO HTTP hits!
    let endpoint_offline = unique_test_endpoint("sched-off", tmp.path());
    let mut off_opts = DaemonOptions::new(tmp.path().join("daemon_offline"));
    off_opts.ipc_endpoint = endpoint_offline;
    off_opts.verifying_key = Some(verifying_key);
    off_opts.update_check_interval = Duration::from_secs(1);
    off_opts.initial_config = Some(AppConfig {
        offline_mode: true,
        update_manifest_url: format!("{actual_base}/manifest.json"),
        ..AppConfig::default()
    });
    let off_daemon = RunningDaemon::start(off_opts)
        .await
        .expect("start offline daemon");
    tokio::time::sleep(Duration::from_millis(1300)).await;
    assert_eq!(
        hits.load(Ordering::Acquire),
        0,
        "scheduler MUST NOT make network requests when offline_mode == true"
    );
    off_daemon.shutdown().await;

    // Part B: Start daemon online, verify CheckAndApplyUpdates hot-reloads signatures!
    let endpoint_online = unique_test_endpoint("sched-on", tmp.path());
    let mut on_opts = DaemonOptions::new(tmp.path().join("daemon_online"));
    on_opts.ipc_endpoint = endpoint_online.clone();
    on_opts.verifying_key = Some(verifying_key);
    on_opts.update_check_interval = Duration::from_secs(3600);
    on_opts.initial_config = Some(AppConfig {
        offline_mode: false,
        update_manifest_url: format!("{actual_base}/manifest.json"),
        cloud_endpoint_url: format!("{actual_base}/reputation"),
        ..AppConfig::default()
    });

    let daemon = RunningDaemon::start(on_opts)
        .await
        .expect("start online daemon");
    let client = IpcClient::connect(&endpoint_online).await.expect("connect");
    let mut events = client.subscribe_events();

    // Before update: target file is Clean.
    assert_eq!(
        daemon.state().scan_engine().scan_file(&target_file).verdict,
        ScanVerdict::Clean
    );

    // Apply signed update over IPC.
    let (updated, ver, _msg) = client
        .check_and_apply_updates()
        .await
        .expect("CheckAndApplyUpdates");
    assert!(updated);
    assert_eq!(ver, 2026120401);
    assert_eq!(
        client.get_status().await.expect("status").db_version,
        2026120401
    );

    // Calling again reports already up-to-date (`updated == false`).
    let (updated2, ver2, _msg2) = client
        .check_and_apply_updates()
        .await
        .expect("second CheckAndApplyUpdates");
    assert!(!updated2);
    assert_eq!(ver2, 2026120401);

    // Now scan target_dir via IPC -> zero-downtime hot-reloaded hash store detects threat!
    let job_id = client
        .start_scan(vec![target_dir], ScanType::Custom)
        .await
        .expect("StartScan post-update");

    let mut saw_hash_hit = false;
    let mut saw_update_event = false;
    tokio::time::timeout(Duration::from_secs(10), async {
        while let Ok(ev) = events.recv().await {
            match ev {
                IpcEvent::UpdateStatus {
                    in_progress: false,
                    current_db_version: 2026120401,
                    ..
                } => {
                    saw_update_event = true;
                }
                IpcEvent::ThreatDetected {
                    job_id: Some(id),
                    report,
                } if id == job_id => {
                    if matches!(
                        report.verdict,
                        ScanVerdict::Malicious {
                            source: DetectionSource::HashExact,
                            ..
                        }
                    ) {
                        saw_hash_hit = true;
                    }
                }
                IpcEvent::ScanCompleted { summary } if summary.job_id == job_id => break,
                _ => {}
            }
        }
    })
    .await
    .expect("timeout waiting for post-update scan");

    assert!(saw_update_event, "expected UpdateStatus broadcast event");
    assert!(
        saw_hash_hit,
        "expected hot-reloaded HashExact ThreatDetected event"
    );

    daemon.shutdown().await;

    // Part C: Start a fresh daemon in online mode with 1s scheduler tick and verify
    // the background scheduler automatically applies the signed update without manual RPC.
    let endpoint_auto = unique_test_endpoint("sched-auto", tmp.path());
    let mut auto_opts = DaemonOptions::new(tmp.path().join("daemon_auto_sched"));
    auto_opts.ipc_endpoint = endpoint_auto.clone();
    auto_opts.verifying_key = Some(verifying_key);
    auto_opts.update_check_interval = Duration::from_secs(1);
    auto_opts.initial_config = Some(AppConfig {
        offline_mode: false,
        update_manifest_url: format!("{actual_base}/manifest.json"),
        cloud_endpoint_url: format!("{actual_base}/reputation"),
        ..AppConfig::default()
    });
    let auto_daemon = RunningDaemon::start(auto_opts)
        .await
        .expect("start auto-scheduled daemon");
    let auto_client = IpcClient::connect(&endpoint_auto)
        .await
        .expect("connect auto daemon");

    let mut auto_updated = false;
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        if auto_client
            .get_status()
            .await
            .expect("poll auto status")
            .db_version
            == 2026120401
        {
            auto_updated = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    assert!(
        auto_updated,
        "background auto-update scheduler should apply v2026120401 automatically"
    );

    auto_daemon.shutdown().await;
    stop_srv.store(true, Ordering::Release);
    let _ = srv_handle.join();
}

#[tokio::test]
async fn daemon_binary_console_mode_accepts_ipc_status_request() {
    let tmp = tempdir().expect("tempdir");
    let data_dir = tmp.path().join("bin_data");
    let endpoint = unique_test_endpoint("bin-console", tmp.path());

    let bin = env!("CARGO_BIN_EXE_s8guard-daemon");
    let mut child = Command::new(bin)
        .args(["--console", "--data-dir"])
        .arg(&data_dir)
        .args(["--pipe-name", &endpoint, "--log-level", "warn"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn s8guard-daemon --console");

    let connect_res = IpcClient::connect_with_timeout(&endpoint, Duration::from_secs(10)).await;
    let status_res = match connect_res {
        Ok(client) => client.get_status().await,
        Err(err) => Err(err),
    };

    // Always clean up child process before asserting.
    let _ = child.kill();
    let _ = child.wait();

    let status = status_res.expect("live s8guard-daemon --console should answer GetStatus");
    assert_eq!(status.version, env!("CARGO_PKG_VERSION"));
    assert_eq!(status.active_scan_jobs, 0);
}
