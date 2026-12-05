// SPDX-License-Identifier: MPL-2.0

//! FC-11 integration tests: `ScanEngine` Stage 3.4 wired to the real
//! `s8guard_cloud::CloudReputationClient` against a hermetic loopback mock edge Worker.
//!
//! Red Line 5: no live malware. "Malicious" samples are harmless synthetic byte buffers
//! (an `MZ` stub, or a random-data PE32+ shell) that are flagged only by the mock server
//! or by local heuristics.

use std::collections::HashMap;
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use s8guard_cloud::testing::{MockHttpServer, MockResponse, RecordedRequest};
use s8guard_cloud::{CloudClientOptions, CloudReputationClient};
use s8guard_core::{
    hash_bytes, CloudReputationProvider, EngineSnapshot, ScanEngine, SignatureHashStore, YaraEngine,
};
use s8guard_pal::{PlatformSecurity, SignatureTrust, StdTestPlatform};
use s8guard_types::{AppConfig, DetectionSource, S8Error, ScanVerdict, ThreatSeverity};
use tempfile::tempdir;

const PE_STUB: &[u8] = b"MZ\x00\x00fc11-synthetic-unknown-executable-stub";

/// Mock edge Worker answering from `table` (`sha256 -> status`), default `unknown`.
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
                    "threat_name": "Trojan.Win32.FC11CloudIoc", "severity": "critical"
                }),
                status => serde_json::json!({ "sha256": sha, "status": status }),
            })
            .collect();
        MockResponse::json(200, serde_json::json!({ "results": results }).to_string())
    })
    .expect("start mock edge")
}

fn online_config(edge: &MockHttpServer) -> AppConfig {
    AppConfig {
        offline_mode: false,
        cloud_endpoint_url: format!("{}/v1/reputation", edge.base_url()),
        ..AppConfig::default()
    }
}

fn engine_with_cloud(
    pal: Arc<dyn PlatformSecurity>,
    config: &AppConfig,
) -> (ScanEngine, Arc<CloudReputationClient>) {
    let client = Arc::new(
        CloudReputationClient::new(config, CloudClientOptions::default()).expect("cloud client"),
    );
    let snapshot = EngineSnapshot::new(
        Arc::new(SignatureHashStore::open_in_memory().expect("hash store")),
        Arc::new(YaraEngine::with_builtin_rules().expect("yara")),
        config.clone(),
    )
    .expect("snapshot")
    .with_cloud_provider(Arc::clone(&client) as Arc<dyn CloudReputationProvider>);
    let engine = ScanEngine::new(pal, snapshot).expect("engine");
    (engine, client)
}

/// Records every query and answers with a fixed verdict.
struct RecordingProvider {
    calls: AtomicUsize,
    queries: Mutex<Vec<(String, String)>>,
}

impl RecordingProvider {
    fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
            queries: Mutex::new(Vec::new()),
        }
    }
}

impl CloudReputationProvider for RecordingProvider {
    fn query_sha256(
        &self,
        sha256_hex: &str,
        file_type_code: &str,
    ) -> Result<Option<ScanVerdict>, S8Error> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut q) = self.queries.lock() {
            q.push((sha256_hex.to_string(), file_type_code.to_string()));
        }
        Ok(None)
    }
}

// --- Compact synthetic PE32+ builder (single section, no imports) --------------------

fn high_entropy_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    (0..len)
        .map(|_| {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            ((z ^ (z >> 31)) & 0xff) as u8
        })
        .collect()
}

/// Harmless PE32+ with one high-entropy RWX `.text` section (random data, never run).
fn build_packed_rwx_pe64() -> Vec<u8> {
    const FILE_ALIGN: usize = 0x200;
    const SECT_ALIGN: u32 = 0x1000;
    const PE_OFF: usize = 0x80;
    const OPT_SIZE: usize = 0xF0;
    const RWX_CODE: u32 = 0x0000_0020 | 0x2000_0000 | 0x4000_0000 | 0x8000_0000;

    let data = high_entropy_bytes(4096, 0xFC11_0000_DEAD_BEEF);
    let headers = (PE_OFF + 4 + 20 + OPT_SIZE + 40).div_ceil(FILE_ALIGN) * FILE_ALIGN;
    let mut buf = vec![0u8; headers + data.len()];
    let le16 = |v: u16| v.to_le_bytes();
    let le32 = |v: u32| v.to_le_bytes();

    buf[0..2].copy_from_slice(b"MZ");
    buf[0x3C..0x40].copy_from_slice(&le32(PE_OFF as u32));
    buf[PE_OFF..PE_OFF + 4].copy_from_slice(b"PE\0\0");
    let coff = PE_OFF + 4;
    buf[coff..coff + 2].copy_from_slice(&le16(0x8664));
    buf[coff + 2..coff + 4].copy_from_slice(&le16(1));
    buf[coff + 16..coff + 18].copy_from_slice(&le16(OPT_SIZE as u16));
    buf[coff + 18..coff + 20].copy_from_slice(&le16(0x0022));
    let opt = coff + 20;
    buf[opt..opt + 2].copy_from_slice(&le16(0x020B));
    buf[opt + 16..opt + 20].copy_from_slice(&le32(SECT_ALIGN));
    buf[opt + 24..opt + 32].copy_from_slice(&0x0000_0001_4000_0000u64.to_le_bytes());
    buf[opt + 32..opt + 36].copy_from_slice(&le32(SECT_ALIGN));
    buf[opt + 36..opt + 40].copy_from_slice(&le32(FILE_ALIGN as u32));
    buf[opt + 48..opt + 50].copy_from_slice(&le16(6));
    buf[opt + 56..opt + 60].copy_from_slice(&le32(2 * SECT_ALIGN));
    buf[opt + 60..opt + 64].copy_from_slice(&le32(headers as u32));
    buf[opt + 68..opt + 70].copy_from_slice(&le16(3));
    buf[opt + 108..opt + 112].copy_from_slice(&le32(16));
    let sec = opt + OPT_SIZE;
    buf[sec..sec + 8].copy_from_slice(b".text\0\0\0");
    buf[sec + 8..sec + 12].copy_from_slice(&le32(data.len() as u32));
    buf[sec + 12..sec + 16].copy_from_slice(&le32(SECT_ALIGN));
    buf[sec + 16..sec + 20].copy_from_slice(&le32(data.len() as u32));
    buf[sec + 20..sec + 24].copy_from_slice(&le32(headers as u32));
    buf[sec + 36..sec + 40].copy_from_slice(&le32(RWX_CODE));
    buf[headers..].copy_from_slice(&data);
    buf
}

// --- Tests ---------------------------------------------------------------------------

#[test]
fn stage_3_4_cloud_reputation_hit_returns_malicious_cloud_source() {
    let mut table = HashMap::new();
    table.insert(hash_bytes(PE_STUB).to_hex(), "malicious");
    let edge = start_edge(table);
    let (engine, _client) =
        engine_with_cloud(Arc::new(StdTestPlatform::new()), &online_config(&edge));

    let report = engine.scan_bytes(PE_STUB, "dropper.exe");
    assert_eq!(
        report.verdict,
        ScanVerdict::Malicious {
            threat_name: "Trojan.Win32.FC11CloudIoc".to_string(),
            severity: ThreatSeverity::Critical,
            source: DetectionSource::CloudReputation,
        }
    );

    // Wire privacy: only the 64-hex digest and type code were sent.
    let requests = edge.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].body_text(),
        format!(
            r#"{{"items":[{{"sha256":"{}","type":"pe"}}]}}"#,
            hash_bytes(PE_STUB).to_hex()
        )
    );
    assert!(!requests[0].body_text().contains("dropper"));
}

#[test]
fn stage_3_4_killswitch_whitelist_rescues_heuristic_false_positive() {
    let dir = tempdir().expect("tempdir");
    let pe = build_packed_rwx_pe64();
    let path = dir.path().join("indie_game_packed.exe");
    fs::write(&path, &pe).expect("write synthetic PE");
    let pal: Arc<dyn PlatformSecurity> = Arc::new(StdTestPlatform::with_signature_trust(
        SignatureTrust::InvalidOrRevoked {
            reason: "synthetic test signature mismatch".to_string(),
        },
    ));

    // 1. Without cloud (offline): local heuristics classify the synthetic PE as malicious.
    let edge = start_edge(HashMap::new());
    let offline_cfg = AppConfig {
        offline_mode: true,
        ..online_config(&edge)
    };
    let (engine, _client) = engine_with_cloud(Arc::clone(&pal), &offline_cfg);
    let local = engine.scan_file(&path);
    assert!(
        matches!(
            local.verdict,
            ScanVerdict::Malicious {
                source: DetectionSource::Heuristic { .. },
                ..
            }
        ),
        "expected heuristic detection, got {:?}",
        local.verdict
    );
    assert_eq!(edge.connection_count(), 0);

    // 2. Online with a global Kill-Switch entry: the false positive is rescued.
    let mut table = HashMap::new();
    table.insert(hash_bytes(&pe).to_hex(), "whitelisted");
    let edge = start_edge(table);
    let (engine, _client) = engine_with_cloud(pal, &online_config(&edge));
    let rescued = engine.scan_file(&path);
    assert_eq!(rescued.verdict, ScanVerdict::WhitelistedCloudKillSwitch);
    assert_eq!(edge.request_count(), 1);
}

#[test]
fn offline_mode_scans_send_zero_packets_and_lru_caches_repeat_scans() {
    let edge = start_edge(HashMap::new());
    let offline_cfg = AppConfig {
        offline_mode: true,
        ..online_config(&edge)
    };
    let (engine, client) = engine_with_cloud(Arc::new(StdTestPlatform::new()), &offline_cfg);

    for _ in 0..10 {
        assert_eq!(
            engine.scan_bytes(PE_STUB, "unknown.exe").verdict,
            ScanVerdict::Clean
        );
    }
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(edge.connection_count(), 0, "offline_mode: zero packets");

    // Go online (engine + client in lock-step, as the daemon does).
    let online = online_config(&edge);
    client.apply_config(&online);
    engine.update_config(online).expect("update config");

    // The same unknown DLL scanned 100 times → exactly one cloud request.
    for _ in 0..100 {
        assert_eq!(
            engine.scan_bytes(PE_STUB, "helper.dll").verdict,
            ScanVerdict::Clean
        );
    }
    assert_eq!(edge.request_count(), 1);

    // Signature hot reload keeps the cloud provider attached (cache still warm).
    engine
        .update_signatures(
            Arc::new(SignatureHashStore::open_in_memory().expect("store")),
            Arc::new(YaraEngine::with_builtin_rules().expect("yara")),
        )
        .expect("hot reload");
    assert!(engine
        .snapshot()
        .expect("snapshot")
        .cloud_provider()
        .is_some());
    let other = b"MZ\x00\x00another-unknown-stub";
    let _ = engine.scan_bytes(other, "other.exe");
    assert_eq!(edge.request_count(), 2);
}

#[test]
fn unreachable_cloud_never_changes_or_stalls_local_verdict() {
    let edge = start_edge(HashMap::new());
    let config = online_config(&edge);
    edge.shutdown();
    let (engine, _client) = engine_with_cloud(Arc::new(StdTestPlatform::new()), &config);

    let started = Instant::now();
    assert_eq!(
        engine.scan_bytes(PE_STUB, "a.exe").verdict,
        ScanVerdict::Clean
    );
    assert!(started.elapsed() <= Duration::from_millis(1600));

    // Circuit breaker: 50 further unknown executables scan without network delay.
    let started = Instant::now();
    for i in 0..50u32 {
        let sample = format!("MZ\x00\x00unknown-{i}");
        assert_eq!(
            engine.scan_bytes(sample.as_bytes(), "b.exe").verdict,
            ScanVerdict::Clean
        );
    }
    assert!(started.elapsed() < Duration::from_millis(1000));
}

#[test]
fn file_type_filter_text_media_signed_and_optional_scripts() {
    let provider = Arc::new(RecordingProvider::new());
    let build = |pal: Arc<dyn PlatformSecurity>, scripts: bool| {
        let cfg = AppConfig {
            cloud_query_scripts: scripts,
            ..AppConfig::default()
        };
        let snapshot = EngineSnapshot::new(
            Arc::new(SignatureHashStore::open_in_memory().expect("store")),
            Arc::new(YaraEngine::with_builtin_rules().expect("yara")),
            cfg,
        )
        .expect("snapshot")
        .with_cloud_provider(Arc::clone(&provider) as Arc<dyn CloudReputationProvider>);
        ScanEngine::new(pal, snapshot).expect("engine")
    };

    // Text / image / audio / video content is never queried, even with scripts enabled.
    let engine = build(Arc::new(StdTestPlatform::new()), true);
    for name in [
        "notes.txt",
        "photo.png",
        "photo.jpg",
        "song.mp3",
        "movie.mp4",
    ] {
        let _ = engine.scan_bytes(b"plain harmless content", name);
    }
    assert_eq!(provider.calls.load(Ordering::SeqCst), 0);

    // Scripts are opt-in.
    let engine_no_scripts = build(Arc::new(StdTestPlatform::new()), false);
    let _ = engine_no_scripts.scan_bytes(b"Write-Output 'hello'", "hello.ps1");
    assert_eq!(provider.calls.load(Ordering::SeqCst), 0);
    let _ = engine.scan_bytes(b"Write-Output 'hello'", "hello.ps1");
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    {
        let q = provider.queries.lock().expect("queries");
        assert_eq!(q[0].0, hash_bytes(b"Write-Output 'hello'").to_hex());
        assert_eq!(q[0].1, "script");
    }

    // Executables that passed OS code-signature verification are never queried.
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("vendor_tool.exe");
    fs::write(&path, PE_STUB).expect("write PE stub");
    let signed = build(
        Arc::new(StdTestPlatform::with_signature_trust(
            SignatureTrust::TrustedThirdParty {
                subject: "CN=Example Vendor".to_string(),
            },
        )),
        true,
    );
    let _ = signed.scan_file(&path);
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);

    // The same unsigned executable is queried as "pe".
    let unsigned = build(Arc::new(StdTestPlatform::new()), false);
    let _ = unsigned.scan_file(&path);
    assert_eq!(provider.calls.load(Ordering::SeqCst), 2);
    let q = provider.queries.lock().expect("queries");
    assert_eq!(q[1].1, "pe");
    assert_eq!(q[1].0.len(), 64);
}
