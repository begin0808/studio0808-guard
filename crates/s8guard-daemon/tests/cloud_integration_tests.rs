// SPDX-License-Identifier: MPL-2.0

//! FC-11 daemon end-to-end tests over the real IPC transport:
//!
//! 1. A scan job flags an unknown executable through Stage 3.4 cloud reputation while
//!    a plain-text file in the same folder is never sent to the cloud.
//! 2. `GetConfig` never exposes BYOK API keys (redaction placeholder); echoing the
//!    placeholder in `UpdateConfig` keeps the stored key on disk.
//! 3. `UpdateConfig { offline_mode: true }` immediately hard-blocks further lookups:
//!    the mock edge sees zero additional connections.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use s8guard_cloud::testing::{MockHttpServer, MockResponse, RecordedRequest};
use s8guard_cloud::CloudClientOptions;
use s8guard_core::hash_bytes;
use s8guard_daemon::{DaemonOptions, IpcClient, RunningDaemon};
use s8guard_pal::StdTestPlatform;
use s8guard_types::{
    ApiKey, AppConfig, CloudByokConfig, DetectionSource, FileScanReport, IpcEvent, ScanSummary,
    ScanType, ScanVerdict, ThreatSeverity, REDACTED_API_KEY_MARKER,
};
use tempfile::tempdir;
use uuid::Uuid;

const PE_STUB_A: &[u8] = b"MZ\x00\x00fc11-daemon-e2e-unknown-executable-A";
const PE_STUB_B: &[u8] = b"MZ\x00\x00fc11-daemon-e2e-unknown-executable-B";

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

fn start_edge(table: HashMap<String, &'static str>) -> MockHttpServer {
    MockHttpServer::start(move |req: &RecordedRequest| {
        let parsed: serde_json::Value =
            serde_json::from_slice(&req.body).unwrap_or(serde_json::Value::Null);
        let results: Vec<serde_json::Value> = parsed["items"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .filter_map(|item| item["sha256"].as_str().map(str::to_string))
            .map(|sha| match table.get(&sha).copied().unwrap_or("unknown") {
                "malicious" => serde_json::json!({
                    "sha256": sha, "status": "malicious",
                    "threat_name": "Trojan.Win32.FC11DaemonIoc", "severity": "high"
                }),
                status => serde_json::json!({ "sha256": sha, "status": status }),
            })
            .collect();
        MockResponse::json(200, serde_json::json!({ "results": results }).to_string())
    })
    .expect("start mock edge")
}

async fn run_scan(
    client: &IpcClient,
    target: PathBuf,
) -> (Vec<FileScanReport>, Option<ScanSummary>) {
    let mut events = client.subscribe_events();
    let job_id = client
        .start_scan(vec![target], ScanType::Custom)
        .await
        .expect("StartScan");
    let mut threats = Vec::new();
    let mut summary = None;
    let collected = tokio::time::timeout(Duration::from_secs(20), async {
        while let Ok(ev) = events.recv().await {
            match ev {
                IpcEvent::ThreatDetected {
                    job_id: Some(id),
                    report,
                } if id == job_id => threats.push(report),
                IpcEvent::ScanCompleted { summary: s } if s.job_id == job_id => {
                    summary = Some(s);
                    break;
                }
                _ => {}
            }
        }
    })
    .await;
    assert!(collected.is_ok(), "timed out waiting for scan events");
    (threats, summary)
}

#[tokio::test]
async fn daemon_cloud_reputation_e2e_redaction_and_offline_toggle() {
    let tmp = tempdir().expect("tempdir");
    let data_dir = tmp.path().join("daemon_data");
    let scan_dir = tmp.path().join("scan_target");
    fs::create_dir_all(&scan_dir).expect("create scan dir");
    fs::write(scan_dir.join("dropper.exe"), PE_STUB_A).expect("write PE stub");
    fs::write(scan_dir.join("notes.txt"), b"plain harmless notes").expect("write txt");

    let mut table = HashMap::new();
    table.insert(hash_bytes(PE_STUB_A).to_hex(), "malicious");
    table.insert(hash_bytes(PE_STUB_B).to_hex(), "malicious");
    let edge = start_edge(table);
    // BYOK provider that must never be reached in this test (edge answers definitively
    // or the daemon is offline).
    let byok = MockHttpServer::start(|_req: &RecordedRequest| MockResponse::json(404, "{}"))
        .expect("byok mock");

    let endpoint = unique_test_endpoint("fc11-cloud", tmp.path());
    let mut opts = DaemonOptions::new(&data_dir);
    opts.ipc_endpoint = endpoint.clone();
    opts.pal = Some(Arc::new(StdTestPlatform::new()));
    opts.cloud_options = CloudClientOptions {
        virustotal_endpoint: format!("{}/api/v3/files", byok.base_url()),
        malwarebazaar_endpoint: format!("{}/api/v1/", byok.base_url()),
        ..CloudClientOptions::default()
    };
    opts.initial_config = Some(AppConfig {
        offline_mode: false,
        cloud_endpoint_url: format!("{}/v1/reputation", edge.base_url()),
        cloud_byok: CloudByokConfig {
            malwarebazaar_api_key: None,
            virustotal_api_key: Some(ApiKey::new("VT-DAEMON-SECRET-KEY").expect("key")),
        },
        ..AppConfig::default()
    });

    let daemon = RunningDaemon::start(opts).await.expect("start daemon");
    let client = IpcClient::connect(&endpoint).await.expect("connect");

    // 1. Scan: the unknown executable is flagged by the cloud; the .txt is never sent.
    let (threats, summary) = run_scan(&client, scan_dir.clone()).await;
    let summary = summary.expect("summary");
    assert_eq!(summary.scanned_files, 2);
    assert_eq!(summary.threats_found, 1);
    assert_eq!(threats.len(), 1);
    assert_eq!(
        threats[0].verdict,
        ScanVerdict::Malicious {
            threat_name: "Trojan.Win32.FC11DaemonIoc".to_string(),
            severity: ThreatSeverity::High,
            source: DetectionSource::CloudReputation,
        }
    );
    let requests = edge.requests();
    assert_eq!(requests.len(), 1, "only the executable is looked up");
    assert!(requests[0]
        .body_text()
        .contains(&hash_bytes(PE_STUB_A).to_hex()));
    assert!(!requests[0].body_text().contains("dropper"));
    assert!(!requests[0].body_text().contains("notes"));
    assert_eq!(byok.connection_count(), 0);

    // 2. GetConfig never exposes the BYOK key; the daemon's config.json keeps it.
    let ipc_cfg = client.get_config().await.expect("GetConfig");
    let vt = ipc_cfg
        .cloud_byok
        .virustotal_api_key
        .clone()
        .expect("key slot present");
    assert!(vt.is_redacted_marker());
    let ipc_json = serde_json::to_string(&ipc_cfg).expect("serialize");
    assert!(!ipc_json.contains("VT-DAEMON-SECRET-KEY"));
    assert!(ipc_json.contains(REDACTED_API_KEY_MARKER));

    // 3. Echo the redacted config back with offline_mode = true.
    let mut offline_cfg = ipc_cfg.clone();
    offline_cfg.offline_mode = true;
    client
        .update_config(offline_cfg)
        .await
        .expect("UpdateConfig offline");
    assert!(daemon.state().cloud_client().is_offline());

    let disk = fs::read_to_string(&daemon.state().paths().config_path).expect("config.json");
    assert!(
        disk.contains("VT-DAEMON-SECRET-KEY"),
        "stored key preserved"
    );
    assert!(!disk.contains(REDACTED_API_KEY_MARKER));
    let active = daemon.state().current_config().expect("active config");
    assert_eq!(
        active
            .cloud_byok
            .virustotal_api_key
            .as_ref()
            .map(ApiKey::expose_secret),
        Some("VT-DAEMON-SECRET-KEY")
    );

    // A NEW unknown executable (listed as malicious at the edge) now stays local-only.
    let connections_before = edge.connection_count();
    fs::write(scan_dir.join("second.exe"), PE_STUB_B).expect("write second stub");
    let (threats, summary) = run_scan(&client, scan_dir.clone()).await;
    assert_eq!(summary.expect("summary").scanned_files, 3);
    assert!(
        threats.is_empty(),
        "offline: no cloud verdicts, got {threats:?}"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        edge.connection_count(),
        connections_before,
        "offline_mode must hard-block every cloud packet"
    );
    assert_eq!(byok.connection_count(), 0);

    daemon.shutdown().await;
}
