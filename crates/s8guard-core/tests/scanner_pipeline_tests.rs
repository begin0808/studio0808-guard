// SPDX-License-Identifier: MPL-2.0

//! End-to-end integration tests for `s8guard_core::scanner` (4-stage scan funnel,
//! hot-swap snapshots, offline-mode enforcement, and cancellable directory scanning).
//!
//! Red Line 5 compliance: EICAR test bytes are XOR-obfuscated with `0x55` and
//! reconstructed solely inside RAM (never written in plaintext to source or disk).

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use s8guard_core::{
    hash_bytes, CloudReputationProvider, DirectoryScanOptions, EngineSnapshot, HashRecord,
    ScanEngine, SignatureHashStore, YaraEngine,
};
use s8guard_pal::{PlatformSecurity, SignatureTrust, StdTestPlatform};
use s8guard_types::{AppConfig, DetectionSource, S8Error, ScanType, ScanVerdict, ThreatSeverity};
use tempfile::tempdir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

/// Standard 68-byte EICAR test vector XOR-obfuscated with `0x55` (Red Line 5).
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

fn build_zip_in_memory(entries: &[(&str, &[u8], CompressionMethod)]) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        for &(name, data, method) in entries {
            let options = SimpleFileOptions::default().compression_method(method);
            writer.start_file(name, options).expect("start zip entry");
            writer.write_all(data).expect("write zip entry bytes");
        }
        writer.finish().expect("finish zip archive");
    }
    cursor.into_inner()
}

/// Configurable mock [`PlatformSecurity`] for deterministic Stage 0 / Stage 1 testing.
struct MockPlatform {
    inner: StdTestPlatform,
    signature_trust: SignatureTrust,
    locked_paths: HashSet<PathBuf>,
    reparse_paths: HashSet<PathBuf>,
    verify_calls: AtomicUsize,
}

impl MockPlatform {
    fn new(signature_trust: SignatureTrust) -> Self {
        Self {
            inner: StdTestPlatform::with_signature_trust(signature_trust.clone()),
            signature_trust,
            locked_paths: HashSet::new(),
            reparse_paths: HashSet::new(),
            verify_calls: AtomicUsize::new(0),
        }
    }

    fn with_locked(mut self, path: PathBuf) -> Self {
        self.locked_paths.insert(path);
        self
    }

    fn with_reparse(mut self, path: PathBuf) -> Self {
        self.reparse_paths.insert(path);
        self
    }

    fn verify_call_count(&self) -> usize {
        self.verify_calls.load(Ordering::Relaxed)
    }
}

impl PlatformSecurity for MockPlatform {
    fn is_reparse_or_symlink(&self, path: &Path) -> Result<bool, S8Error> {
        if self.reparse_paths.contains(path) {
            return Ok(true);
        }
        self.inner.is_reparse_or_symlink(path)
    }

    fn open_safe_readonly(&self, path: &Path) -> Result<File, S8Error> {
        if self.reparse_paths.contains(path) {
            return Err(S8Error::ReparsePointBlocked {
                path: path.to_path_buf(),
            });
        }
        if self.locked_paths.contains(path) {
            return Err(S8Error::FileLocked {
                path: path.to_path_buf(),
            });
        }
        self.inner.open_safe_readonly(path)
    }

    fn verify_code_signature(&self, path: &Path) -> Result<SignatureTrust, S8Error> {
        self.verify_calls.fetch_add(1, Ordering::Relaxed);
        if self.reparse_paths.contains(path) {
            return Err(S8Error::ReparsePointBlocked {
                path: path.to_path_buf(),
            });
        }
        if self.locked_paths.contains(path) {
            return Err(S8Error::FileLocked {
                path: path.to_path_buf(),
            });
        }
        Ok(self.signature_trust.clone())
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

struct RecordingCloudProvider {
    calls: AtomicUsize,
    recorded_queries: Mutex<Vec<(String, String)>>,
    response: Option<ScanVerdict>,
}

impl RecordingCloudProvider {
    fn new(response: Option<ScanVerdict>) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            recorded_queries: Mutex::new(Vec::new()),
            response,
        }
    }
}

impl CloudReputationProvider for RecordingCloudProvider {
    fn query_sha256(
        &self,
        sha256_hex: &str,
        file_type_code: &str,
    ) -> Result<Option<ScanVerdict>, S8Error> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut guard) = self.recorded_queries.lock() {
            guard.push((sha256_hex.to_string(), file_type_code.to_string()));
        }
        Ok(self.response.clone())
    }
}

fn default_engine_with_pal(pal: Arc<dyn PlatformSecurity>, config: AppConfig) -> ScanEngine {
    let hash_store = Arc::new(SignatureHashStore::open_in_memory().expect("open hash store"));
    let yara_engine = Arc::new(YaraEngine::with_builtin_rules().expect("compile builtin yara"));
    let snapshot =
        EngineSnapshot::new(hash_store, yara_engine, config).expect("create engine snapshot");
    ScanEngine::new(pal, snapshot).expect("create scan engine")
}

#[test]
fn eicar_detected_directly_in_memory_and_inside_two_layer_nested_zip() {
    // Acceptance Criterion #1: dynamic 68-byte EICAR detected directly and inside 2-layer ZIP.
    let engine = default_engine_with_pal(Arc::new(StdTestPlatform::new()), AppConfig::default());
    let eicar = assemble_eicar_in_ram();

    // 1. Direct RAM scan.
    let direct_report = engine.scan_bytes(&eicar, "eicar_ram.com");
    assert_eq!(direct_report.size_bytes, 68);
    assert!(matches!(
        direct_report.verdict,
        ScanVerdict::Malicious {
            ref threat_name,
            severity: ThreatSeverity::Critical,
            source: DetectionSource::YaraRule { ref rule_name },
        } if threat_name == "EICAR-Test-File" && rule_name == "S8_EICAR_Standard_Test_File"
    ));

    // 2. Two-layer nested ZIP strictly in memory (`outer.zip -> inner.zip -> eicar.com`).
    let inner_zip = build_zip_in_memory(&[("eicar.com", &eicar, CompressionMethod::Deflated)]);
    let outer_zip = build_zip_in_memory(&[("inner.zip", &inner_zip, CompressionMethod::Deflated)]);

    let nested_report = engine.scan_bytes(&outer_zip, "outer.zip");
    assert!(
        matches!(
            nested_report.verdict,
            ScanVerdict::Malicious {
                ref threat_name,
                severity: ThreatSeverity::Critical,
                source: DetectionSource::YaraRule { ref rule_name },
            } if threat_name.contains("EICAR-Test-File")
                && threat_name.contains("outer.zip -> inner.zip -> eicar.com")
                && rule_name == "S8_EICAR_Standard_Test_File"
        ),
        "unexpected nested verdict: {:?}",
        nested_report.verdict
    );
}

#[test]
fn zip_bomb_detected_by_scan_pipeline_without_memory_blowup() {
    // Acceptance Criterion #2 via full ScanEngine funnel.
    let engine = default_engine_with_pal(Arc::new(StdTestPlatform::new()), AppConfig::default());

    let zeros_20mb = vec![0u8; 20 * 1024 * 1024];
    let bomb_zip = build_zip_in_memory(&[("bomb.dat", &zeros_20mb, CompressionMethod::Deflated)]);
    drop(zeros_20mb);

    let report = engine.scan_bytes(&bomb_zip, "disguised_bomb.jpg");
    assert!(
        matches!(
            report.verdict,
            ScanVerdict::Malicious { ref threat_name, .. } if threat_name.contains("ArchiveBombDetected")
        ),
        "expected ArchiveBombDetected verdict, got: {:?}",
        report.verdict
    );

    // Regression (v1.11.1): Krita `.kra` blank canvas template with >100:1 PNG ratio must stop
    // unpacking safely without raising a false-positive Malicious verdict.
    let kra_report = engine.scan_bytes(&bomb_zip, "Designcinema16_10_2484x1200_96dpiRGB_8bit_.kra");
    assert_eq!(
        kra_report.verdict,
        ScanVerdict::Clean,
        "benign .kra high-ratio canvas must not false-positive: {:?}",
        kra_report.verdict
    );

    // Zip Slip inside a `.kra` or `.jar` must STILL always be caught as Malicious!
    let slip_kra = build_zip_in_memory(&[(
        "../../Windows/System32/evil.dll",
        b"synthetic-payload",
        CompressionMethod::Stored,
    )]);
    let slip_report = engine.scan_bytes(&slip_kra, "evil_template.kra");
    assert!(
        matches!(
            slip_report.verdict,
            ScanVerdict::Malicious { ref threat_name, .. } if threat_name.contains("Zip Slip")
        ),
        "Zip Slip inside .kra must stay Malicious, got: {:?}",
        slip_report.verdict
    );
}

#[test]
fn trusted_os_vendor_short_circuits_stage1_whitelist() {
    // Acceptance Criterion #3: MockPlatform returning TrustedOsVendor short-circuits Stage 1.
    let dir = tempdir().expect("create tempdir");
    let exe_path = dir.path().join("signed_os_binary.exe");
    // Minimal MZ header so Stage 1 treats it as an executable format.
    let fake_pe = b"MZ\x90\x00synthetic-os-binary-content";
    fs::write(&exe_path, fake_pe).expect("write dummy exe");

    let hash_store = Arc::new(SignatureHashStore::open_in_memory().expect("open hash store"));
    // Even if its hash were somehow added to malicious_hashes, Stage 1 TrustedOsVendor fires first.
    let digest = hash_bytes(fake_pe);
    hash_store
        .import_malicious_hashes(&[HashRecord::new(
            *digest.as_bytes(),
            "FalsePositive.Test",
            ThreatSeverity::High,
        )])
        .expect("import hash");

    let pal = Arc::new(MockPlatform::new(SignatureTrust::TrustedOsVendor {
        subject: "Microsoft Windows".to_string(),
    }));
    let yara_engine = Arc::new(YaraEngine::with_builtin_rules().expect("compile yara"));
    let snapshot =
        EngineSnapshot::new(hash_store, yara_engine, AppConfig::default()).expect("snapshot");
    let engine = ScanEngine::new(pal.clone(), snapshot).expect("engine");

    let report = engine.scan_file(&exe_path);
    assert_eq!(
        report.verdict,
        ScanVerdict::WhitelistedTrustedSigner {
            signer: "Microsoft Windows".to_string(),
        }
    );
    assert_eq!(pal.verify_call_count(), 1);
    assert_eq!(report.sha256, Some(digest.to_hex()));
}

#[test]
fn stage0_maps_file_locked_reparse_empty_and_too_large() {
    let dir = tempdir().expect("create tempdir");
    let locked_path = dir.path().join("pagefile.sys");
    let reparse_path = dir.path().join("junction_trap.txt");
    let empty_path = dir.path().join("empty.txt");
    let large_path = dir.path().join("too_large.bin");

    fs::write(&locked_path, b"locked content").expect("write locked file");
    fs::write(&reparse_path, b"reparse target").expect("write reparse file");
    fs::write(&empty_path, b"").expect("write empty file");
    fs::write(&large_path, vec![0x42u8; 2 * 1024 * 1024]).expect("write 2 MiB file");

    let pal = Arc::new(
        MockPlatform::new(SignatureTrust::Unsigned)
            .with_locked(locked_path.clone())
            .with_reparse(reparse_path.clone()),
    );
    let cfg = AppConfig {
        max_file_size_mb: 1,
        ..AppConfig::default()
    };
    let engine = default_engine_with_pal(pal, cfg);

    // S8Error::FileLocked -> ScanVerdict::SkippedLocked
    assert_eq!(
        engine.scan_file(&locked_path).verdict,
        ScanVerdict::SkippedLocked
    );

    // Reparse point -> ScanVerdict::SkippedReparsePoint
    assert_eq!(
        engine.scan_file(&reparse_path).verdict,
        ScanVerdict::SkippedReparsePoint
    );

    // 0-byte file -> ScanVerdict::Clean
    assert_eq!(engine.scan_file(&empty_path).verdict, ScanVerdict::Clean);

    // File > max_file_size_mb -> ScanVerdict::SkippedTooLarge
    assert_eq!(
        engine.scan_file(&large_path).verdict,
        ScanVerdict::SkippedTooLarge {
            size_bytes: 2 * 1024 * 1024,
        }
    );
}

#[test]
fn stage1_killswitch_and_stage2_hash_exact_funnel_order() {
    let hash_store = Arc::new(SignatureHashStore::open_in_memory().expect("open hash store"));
    let yara_engine = Arc::new(YaraEngine::with_builtin_rules().expect("compile yara"));

    let sample_bad = b"synthetic-known-bad-hash-payload";
    let bad_digest = hash_bytes(sample_bad);
    hash_store
        .import_malicious_hashes(&[HashRecord::new(
            *bad_digest.as_bytes(),
            "Trojan.Win32.ExactHashTest",
            ThreatSeverity::Critical,
        )])
        .expect("import hash");

    let snapshot = EngineSnapshot::new(Arc::clone(&hash_store), yara_engine, AppConfig::default())
        .expect("snapshot");
    let engine = ScanEngine::new(Arc::new(StdTestPlatform::new()), snapshot).expect("engine");

    // Stage 2 exact hash hit.
    let hit_report = engine.scan_bytes(sample_bad, "sample.bin");
    assert_eq!(
        hit_report.verdict,
        ScanVerdict::Malicious {
            threat_name: "Trojan.Win32.ExactHashTest".to_string(),
            severity: ThreatSeverity::Critical,
            source: DetectionSource::HashExact,
        }
    );

    // Adding the same hash to Kill-Switch overrides Stage 2 & Stage 3 completely.
    hash_store
        .add_killswitch_hash(*bad_digest.as_bytes())
        .expect("add killswitch");
    let ks_report = engine.scan_bytes(sample_bad, "sample.bin");
    assert_eq!(ks_report.verdict, ScanVerdict::WhitelistedCloudKillSwitch);
}

#[test]
fn offline_mode_hard_blocks_cloud_reputation_queries() {
    let hash_store = Arc::new(SignatureHashStore::open_in_memory().expect("open hash store"));
    let yara_engine = Arc::new(YaraEngine::with_builtin_rules().expect("compile yara"));
    let cloud = Arc::new(RecordingCloudProvider::new(Some(ScanVerdict::Malicious {
        threat_name: "Cloud.Test.Reputation".to_string(),
        severity: ThreatSeverity::High,
        source: DetectionSource::CloudReputation,
    })));

    // Minimal MZ buffer (triggers PE path without hitting local heuristic malicious threshold).
    let pe_stub = b"MZ\x00\x00short-stub-for-cloud-hook";
    let expected_hex = hash_bytes(pe_stub).to_hex();

    // 1. offline_mode = true -> ZERO cloud calls (Red Line 4).
    let offline_cfg = AppConfig {
        offline_mode: true,
        ..AppConfig::default()
    };
    let snap_offline = EngineSnapshot::new(
        Arc::clone(&hash_store),
        Arc::clone(&yara_engine),
        offline_cfg,
    )
    .expect("offline snapshot")
    .with_cloud_provider(Arc::clone(&cloud) as Arc<dyn CloudReputationProvider>);

    let engine = ScanEngine::new(Arc::new(StdTestPlatform::new()), snap_offline).expect("engine");
    let r_offline = engine.scan_bytes(pe_stub, "unknown.exe");
    assert_eq!(r_offline.verdict, ScanVerdict::Clean);
    assert_eq!(
        cloud.calls.load(Ordering::SeqCst),
        0,
        "offline_mode MUST hard-block all cloud lookups"
    );

    // 2. Hot-swap to offline_mode = false -> cloud queried with ONLY 64-char hex + "pe".
    engine
        .update_config(AppConfig {
            offline_mode: false,
            ..AppConfig::default()
        })
        .expect("switch to online config");

    let r_online = engine.scan_bytes(pe_stub, "unknown.exe");
    assert_eq!(
        r_online.verdict,
        ScanVerdict::Malicious {
            threat_name: "Cloud.Test.Reputation".to_string(),
            severity: ThreatSeverity::High,
            source: DetectionSource::CloudReputation,
        }
    );
    assert_eq!(cloud.calls.load(Ordering::SeqCst), 1);
    let queries = cloud.recorded_queries.lock().expect("lock queries");
    assert_eq!(queries.len(), 1);
    assert_eq!(queries[0].0, expected_hex);
    assert_eq!(queries[0].0.len(), 64);
    assert_eq!(queries[0].1, "pe");
}

#[test]
fn hot_swap_signatures_updates_rules_without_interrupting_old_snapshot() {
    let engine = default_engine_with_pal(Arc::new(StdTestPlatform::new()), AppConfig::default());
    let old_snap = engine.snapshot().expect("get initial snapshot");

    let marker = b"STUDIO0808_HOT_RELOAD_NEW_RULE_TOKEN";
    assert_eq!(
        engine.scan_bytes(marker, "target.dat").verdict,
        ScanVerdict::Clean
    );

    // Hot-swap in a new YARA ruleset containing a rule for `marker`.
    let new_yara = Arc::new(
        YaraEngine::from_source(
            "hotreload.yar",
            r#"
rule S8_HotReload_Test {
    meta:
        threat_name = "Test.HotReload.Hit"
        severity = "high"
    strings:
        $tok = "STUDIO0808_HOT_RELOAD_NEW_RULE_TOKEN"
    condition:
        $tok
}
"#,
        )
        .expect("compile new yara"),
    );
    let new_hash_store = Arc::new(SignatureHashStore::open_in_memory().expect("new hash store"));
    engine
        .update_signatures(new_hash_store, new_yara)
        .expect("hot-swap signatures");

    // New scan immediately sees the updated ruleset.
    let updated_report = engine.scan_bytes(marker, "target.dat");
    assert!(matches!(
        updated_report.verdict,
        ScanVerdict::Malicious { ref threat_name, .. } if threat_name == "Test.HotReload.Hit"
    ));

    // Old in-flight snapshot remains untouched and clean.
    let inflight_report = engine.scan_bytes_with_snapshot(marker, "target.dat", &old_snap);
    assert_eq!(inflight_report.verdict, ScanVerdict::Clean);
}

#[test]
fn cancellable_directory_scan_stops_cleanly_without_deadlock() {
    // Acceptance Criterion #4: multi-file directory scan cancelled mid-flight cleanly without deadlock.
    let dir = tempdir().expect("create tempdir");
    let total_files = 120usize;

    for idx in 0..total_files {
        let sub = dir.path().join(format!("bucket_{}", idx % 6));
        fs::create_dir_all(&sub).expect("create subdir");
        let file_path = sub.join(format!("file_{idx:03}.txt"));
        fs::write(&file_path, format!("Studio0808 clean file #{idx}")).expect("write test file");
    }

    let engine = default_engine_with_pal(Arc::new(StdTestPlatform::new()), AppConfig::default());

    // First verify a complete non-cancelled scan covers all 120 files.
    let full_outcome = engine
        .scan_directory(
            dir.path(),
            DirectoryScanOptions::default()
                .with_scan_type(ScanType::Custom)
                .with_worker_threads(2),
            |_ev| {},
        )
        .expect("full directory scan");
    assert!(!full_outcome.summary.cancelled);
    assert_eq!(full_outcome.summary.scanned_files, total_files as u64);
    assert_eq!(full_outcome.summary.threats_found, 0);
    assert_eq!(full_outcome.summary.errors, 0);

    // Now launch a scan and flip `cancel_flag` after 5 files inside the progress callback.
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let cancel_in_cb = Arc::clone(&cancel_flag);
    let progress_events = Arc::new(AtomicUsize::new(0));
    let progress_in_cb = Arc::clone(&progress_events);

    let cancelled_outcome = engine
        .scan_directory(
            dir.path(),
            DirectoryScanOptions::default()
                .with_worker_threads(2)
                .with_cancel_flag(cancel_flag),
            move |ev| {
                let seen = progress_in_cb.fetch_add(1, Ordering::SeqCst) + 1;
                if seen >= 5 || ev.scanned_files >= 5 {
                    cancel_in_cb.store(true, Ordering::Release);
                }
            },
        )
        .expect("cancelled directory scan must complete without deadlock");

    assert!(cancelled_outcome.summary.cancelled);
    assert!(
        cancelled_outcome.summary.scanned_files >= 5,
        "at least 5 files should have been processed before cancellation"
    );
    assert!(
        cancelled_outcome.summary.scanned_files < total_files as u64,
        "cancellation should stop before scanning all {total_files} files, scanned {}",
        cancelled_outcome.summary.scanned_files
    );
}
