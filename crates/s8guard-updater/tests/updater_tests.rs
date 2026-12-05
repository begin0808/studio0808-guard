// SPDX-License-Identifier: MPL-2.0

//! Comprehensive security and end-to-end integration tests for `s8guard-updater` (`FC-06`).
//!
//! Covers:
//! 1. End-to-end keygen -> pack -> Ed25519 verify -> zero-downtime `ScanEngine` hot reload
//! 2. Manifest tampering & bundle byte tampering -> `S8Error::SignatureInvalid` + snapshot preservation
//! 3. Wrong public key, Base64 signature support, and built-in official key validation
//! 4. Anti-Rollback attack (`1002 -> 1001` & replay `1002 -> 1002`) -> `S8Error::RollbackDetected` + admin override
//! 5. Pure `offline_mode == true` hard short-circuit (`S8Error::OfflineModeBlocked`) + local dir import
//! 6. Anti-decompression-bomb Zstd guard & anti-Tar-Slip (`../` & symlink entries) -> `S8Error::ArchiveBombDetected`
//! 7. Live loopback HTTP online fetch, streaming SHA-256 verification, hot reload, and SemVer version check

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::thread;

use s8guard_core::{hash_bytes, EngineSnapshot, ScanEngine, SignatureHashStore, YaraEngine};
use s8guard_pal::StdTestPlatform;
use s8guard_types::{AppConfig, DetectionSource, S8Error, ScanVerdict, ThreatSeverity};
use s8guard_updater::{
    check_app_version, extract_verified_bundle, official_verifying_key, pack_and_sign_bundle,
    sign_bytes_hex, verify_manifest_signature, BundleLimits, GeneratedKeypair, PackBundleRequest,
    SignatureUpdater, UpdateOptions, MANIFEST_FILENAME, MANIFEST_SIG_FILENAME,
};
use tempfile::tempdir;

fn make_test_engine() -> ScanEngine {
    let pal = Arc::new(StdTestPlatform::new());
    let store = Arc::new(SignatureHashStore::open_in_memory().expect("open in-memory store"));
    let yara = Arc::new(YaraEngine::with_builtin_rules().expect("compile builtin yara"));
    let snapshot = EngineSnapshot::new(store, yara, AppConfig::default()).expect("create snapshot");
    ScanEngine::new(pal, snapshot).expect("create scan engine")
}

struct SyntheticBundleSpec<'a> {
    db_version: u64,
    hashes_text: &'a str,
    yara_rule_text: &'a str,
    whitelist_text: &'a str,
    bundle_url_base: &'a str,
    min_app: &'a str,
    latest_app: &'a str,
}

fn pack_synthetic_bundle(
    signing_key: &s8guard_updater::SigningKey,
    spec: SyntheticBundleSpec<'_>,
) -> (tempfile::TempDir, s8guard_updater::PackedBundleOutput) {
    let dir = tempdir().expect("tempdir");
    let inputs = dir.path().join("inputs");
    let yara_dir = inputs.join("yara");
    let out_dir = dir.path().join("out");
    fs::create_dir_all(&yara_dir).expect("create yara dir");

    let hashes_path = inputs.join("hashes.txt");
    fs::write(&hashes_path, spec.hashes_text).expect("write hashes");

    let whitelist_path = inputs.join("whitelist.txt");
    fs::write(&whitelist_path, spec.whitelist_text).expect("write whitelist");

    if !spec.yara_rule_text.trim().is_empty() {
        fs::write(yara_dir.join("synthetic.yar"), spec.yara_rule_text).expect("write yara");
    }

    let mut req = PackBundleRequest::new(spec.db_version);
    req.hashes_path = Some(hashes_path);
    req.yara_dir = Some(yara_dir);
    req.whitelist_path = Some(whitelist_path);
    req.bundle_url_base = spec.bundle_url_base.to_string();
    req.min_app_version = spec.min_app.to_string();
    req.latest_app_version = spec.latest_app.to_string();
    req.release_notes = Some(format!("Synthetic signature release v{}", spec.db_version));
    req.app_installer_sha256 = Some("a".repeat(64));

    let packed = pack_and_sign_bundle(&req, signing_key, &out_dir).expect("pack and sign bundle");
    (dir, packed)
}

#[test]
fn e2e_pack_verify_and_hot_reload_scan_engine() {
    let keypair = GeneratedKeypair::generate();
    let engine = make_test_engine();

    let hash_payload = b"Studio0808-Synthetic-Hash-Target-v1002-Payload";
    let hash_hex = hash_bytes(hash_payload).to_hex();

    let yara_payload = b"PrefixData__S8_SYNTHETIC_DYNAMIC_MARKER_1002__SuffixData";
    let custom_yara = r#"
rule S8_Test_Dynamic_Marker_v1002 {
    meta:
        threat_name = "Trojan.Test.DynamicYara1002"
        severity = "high"
        description = "Synthetic FC-06 hot-reload test rule"
    strings:
        $marker = "S8_SYNTHETIC_DYNAMIC_MARKER_1002" ascii
    condition:
        $marker
}
"#;

    let whitelisted_payload = b"Studio0808-KillSwitch-Override-Sample-v1002";
    let whitelisted_hex = hash_bytes(whitelisted_payload).to_hex();

    let hashes_txt = format!(
        "# Synthetic malicious hashes\n\
         {hash_hex}|Trojan.Test.SyntheticHash1002|critical\n\
         {whitelisted_hex}|FalsePositive.ShouldBeOverridden|high\n"
    );
    let whitelist_txt = format!("{whitelisted_hex}\n");

    // Pre-update: both samples must be Clean.
    assert_eq!(
        engine.scan_bytes(hash_payload, "hash_sample.bin").verdict,
        ScanVerdict::Clean
    );
    assert_eq!(
        engine.scan_bytes(yara_payload, "yara_sample.bin").verdict,
        ScanVerdict::Clean
    );

    // Capture an in-flight snapshot BEFORE hot reload to verify zero interruption.
    let pre_update_snapshot = engine.snapshot().expect("capture pre-update snapshot");

    let (_pack_tmp, packed) = pack_synthetic_bundle(
        keypair.signing_key(),
        SyntheticBundleSpec {
            db_version: 1002,
            hashes_text: &hashes_txt,
            yara_rule_text: custom_yara,
            whitelist_text: &whitelist_txt,
            bundle_url_base: "https://updates.studio0808.dev/guard",
            min_app: "0.1.0",
            latest_app: "0.2.0",
        },
    );

    let state_dir = tempdir().expect("state dir");
    let updater = SignatureUpdater::with_verifying_key(state_dir.path(), keypair.verifying_key())
        .expect("create updater")
        .with_current_app_version("0.1.0");

    let bundle_dir = packed.manifest_path.parent().expect("bundle output dir");
    let result = updater
        .apply_from_local_dir(bundle_dir, Some(&engine))
        .expect("apply local update");

    assert_eq!(result.previous_db_version, 0);
    assert_eq!(result.new_db_version, 1002);
    assert_eq!(result.hashes_loaded, 2);
    assert_eq!(result.killswitch_loaded, 1);
    assert!(result.yara_rules_loaded >= 1);
    assert!(result.yara_compile_errors.is_empty());
    assert!(!result.rollback_overridden);
    assert!(result.app_version_check.update_available);
    assert!(!result.app_version_check.upgrade_required);

    // Post-update (NO restart!): immediately detected as Malicious / Kill-Switch Whitelisted!
    assert_eq!(
        engine.scan_bytes(hash_payload, "hash_sample.bin").verdict,
        ScanVerdict::Malicious {
            threat_name: "Trojan.Test.SyntheticHash1002".to_string(),
            severity: ThreatSeverity::Critical,
            source: DetectionSource::HashExact,
        }
    );
    assert_eq!(
        engine.scan_bytes(yara_payload, "yara_sample.bin").verdict,
        ScanVerdict::Malicious {
            threat_name: "Trojan.Test.DynamicYara1002".to_string(),
            severity: ThreatSeverity::High,
            source: DetectionSource::YaraRule {
                rule_name: "S8_Test_Dynamic_Marker_v1002".to_string(),
            },
        }
    );
    assert_eq!(
        engine
            .scan_bytes(whitelisted_payload, "whitelisted_sample.bin")
            .verdict,
        ScanVerdict::WhitelistedCloudKillSwitch
    );

    // In-flight snapshot captured before swap remains consistent and undisturbed.
    assert_eq!(
        engine
            .scan_bytes_with_snapshot(hash_payload, "hash_sample.bin", &pre_update_snapshot)
            .verdict,
        ScanVerdict::Clean
    );

    // Cold reload from persisted state_dir reproduces the exact updated detection capability.
    let (persisted_store, persisted_yara) = updater
        .load_persisted_signatures()
        .expect("load persisted signatures")
        .expect("persisted signatures must exist");
    let reloaded_engine = ScanEngine::new(
        Arc::new(StdTestPlatform::new()),
        EngineSnapshot::new(persisted_store, persisted_yara, AppConfig::default())
            .expect("reloaded snapshot"),
    )
    .expect("reloaded engine");
    assert!(matches!(
        reloaded_engine
            .scan_bytes(yara_payload, "yara_sample.bin")
            .verdict,
        ScanVerdict::Malicious { .. }
    ));
}

#[test]
fn tampered_manifest_and_bundle_rejected_preserving_old_snapshot() {
    let keypair = GeneratedKeypair::generate();
    let engine = make_test_engine();
    let state_dir = tempdir().expect("state dir");
    let updater = SignatureUpdater::with_verifying_key(state_dir.path(), keypair.verifying_key())
        .expect("create updater");

    // First install a valid v1001 baseline.
    let v1001_payload = b"Studio0808-Baseline-v1001";
    let v1001_hex = hash_bytes(v1001_payload).to_hex();
    let (_tmp1, packed1) = pack_synthetic_bundle(
        keypair.signing_key(),
        SyntheticBundleSpec {
            db_version: 1001,
            hashes_text: &format!("{v1001_hex}|Trojan.Baseline.v1001|high\n"),
            yara_rule_text: "",
            whitelist_text: "",
            bundle_url_base: "https://updates.studio0808.dev/guard",
            min_app: "0.1.0",
            latest_app: "0.1.0",
        },
    );
    updater
        .apply_from_local_dir(packed1.manifest_path.parent().expect("dir"), Some(&engine))
        .expect("install v1001");
    assert_eq!(updater.current_db_version().expect("version"), 1001);

    // Case A: Tamper 1 character in v1002 manifest.json.
    let (_tmp2, packed2) = pack_synthetic_bundle(
        keypair.signing_key(),
        SyntheticBundleSpec {
            db_version: 1002,
            hashes_text: &format!("{v1001_hex}|Trojan.V1002|critical\n"),
            yara_rule_text: "",
            whitelist_text: "",
            bundle_url_base: "https://updates.studio0808.dev/guard",
            min_app: "0.1.0",
            latest_app: "0.1.0",
        },
    );
    let mut manifest_bytes = fs::read(&packed2.manifest_path).expect("read manifest");
    // Flip a character inside the release_notes field while keeping valid JSON!
    let manifest_str = String::from_utf8(manifest_bytes.clone()).expect("utf8");
    let tampered_str = manifest_str.replacen("Synthetic", "Tampered!", 1);
    assert_ne!(manifest_str, tampered_str);
    manifest_bytes = tampered_str.into_bytes();
    fs::write(&packed2.manifest_path, &manifest_bytes).expect("write tampered manifest");

    let err = updater
        .apply_from_local_dir(packed2.manifest_path.parent().expect("dir"), Some(&engine))
        .expect_err("tampered manifest must fail");
    assert!(
        matches!(err, S8Error::SignatureInvalid { .. }),
        "expected SignatureInvalid, got {err:?}"
    );
    // Old snapshot and persisted DB version must be untouched!
    assert_eq!(updater.current_db_version().expect("version"), 1001);
    assert_eq!(
        engine.scan_bytes(v1001_payload, "base.bin").verdict,
        ScanVerdict::Malicious {
            threat_name: "Trojan.Baseline.v1001".to_string(),
            severity: ThreatSeverity::High,
            source: DetectionSource::HashExact,
        }
    );

    // Case B: Valid manifest.json + valid signature, but flip 1 byte in .bundle.zst!
    let (_tmp3, packed3) = pack_synthetic_bundle(
        keypair.signing_key(),
        SyntheticBundleSpec {
            db_version: 1003,
            hashes_text: &format!("{v1001_hex}|Trojan.V1003|critical\n"),
            yara_rule_text: "",
            whitelist_text: "",
            bundle_url_base: "https://updates.studio0808.dev/guard",
            min_app: "0.1.0",
            latest_app: "0.1.0",
        },
    );
    let mut bundle_bytes = fs::read(&packed3.bundle_path).expect("read bundle");
    let last = bundle_bytes.len() - 1;
    bundle_bytes[last] ^= 0x01;
    fs::write(&packed3.bundle_path, &bundle_bytes).expect("write tampered bundle");

    let err_bundle = updater
        .apply_from_local_dir(packed3.manifest_path.parent().expect("dir"), Some(&engine))
        .expect_err("tampered bundle must fail");
    assert!(
        matches!(err_bundle, S8Error::SignatureInvalid { .. }),
        "expected SignatureInvalid for tampered bundle, got {err_bundle:?}"
    );
    assert_eq!(updater.current_db_version().expect("version"), 1001);
}

#[test]
fn rollback_attack_blocked_and_admin_override_audited() {
    let keypair = GeneratedKeypair::generate();
    let engine = make_test_engine();
    let state_dir = tempdir().expect("state dir");

    let (_tmp_old, packed_1001) = pack_synthetic_bundle(
        keypair.signing_key(),
        SyntheticBundleSpec {
            db_version: 1001,
            hashes_text: "",
            yara_rule_text: "",
            whitelist_text: "",
            bundle_url_base: "https://updates.studio0808.dev/guard",
            min_app: "0.1.0",
            latest_app: "0.1.0",
        },
    );
    let (_tmp_new, packed_1002) = pack_synthetic_bundle(
        keypair.signing_key(),
        SyntheticBundleSpec {
            db_version: 1002,
            hashes_text: "",
            yara_rule_text: "",
            whitelist_text: "",
            bundle_url_base: "https://updates.studio0808.dev/guard",
            min_app: "0.1.0",
            latest_app: "0.1.0",
        },
    );

    let updater = SignatureUpdater::with_verifying_key(state_dir.path(), keypair.verifying_key())
        .expect("create updater");

    // Install v1002 first.
    updater
        .apply_from_local_dir(
            packed_1002.manifest_path.parent().expect("dir"),
            Some(&engine),
        )
        .expect("install v1002");
    assert_eq!(updater.current_db_version().expect("version"), 1002);

    // Attempt rollback to legitimately signed v1001 -> MUST fail with RollbackDetected!
    let err_older = updater
        .apply_from_local_dir(
            packed_1001.manifest_path.parent().expect("dir"),
            Some(&engine),
        )
        .expect_err("rollback to 1001 must be blocked");
    assert!(
        matches!(
            err_older,
            S8Error::RollbackDetected {
                current: 1002,
                incoming: 1001
            }
        ),
        "unexpected error: {err_older:?}"
    );

    // Attempt replay of same version v1002 -> MUST also fail with RollbackDetected!
    let err_same = updater
        .apply_from_local_dir(
            packed_1002.manifest_path.parent().expect("dir"),
            Some(&engine),
        )
        .expect_err("same-version replay must be blocked");
    assert!(
        matches!(
            err_same,
            S8Error::RollbackDetected {
                current: 1002,
                incoming: 1002
            }
        ),
        "unexpected error: {err_same:?}"
    );

    // Explicit administrator repair override allows rollback and records rollback_overridden = true.
    let repair_updater =
        SignatureUpdater::with_verifying_key(state_dir.path(), keypair.verifying_key())
            .expect("create repair updater")
            .with_options(UpdateOptions {
                force_allow_rollback: true,
                ..UpdateOptions::default()
            });
    let repaired = repair_updater
        .apply_from_local_dir(
            packed_1001.manifest_path.parent().expect("dir"),
            Some(&engine),
        )
        .expect("force repair must succeed");
    assert!(repaired.rollback_overridden);
    assert_eq!(repaired.previous_db_version, 1002);
    assert_eq!(repaired.new_db_version, 1001);
}

#[test]
fn offline_mode_hard_blocks_online_update_but_allows_local_dir() {
    let keypair = GeneratedKeypair::generate();
    let engine = make_test_engine();
    let state_dir = tempdir().expect("state dir");
    let updater = SignatureUpdater::with_verifying_key(state_dir.path(), keypair.verifying_key())
        .expect("create updater");

    let offline_cfg = AppConfig {
        offline_mode: true,
        update_manifest_url: "https://updates.studio0808.dev/guard/manifest.json".to_string(),
        ..AppConfig::default()
    };

    let online_err = updater
        .check_and_apply_online(&offline_cfg, Some(&engine))
        .expect_err("offline_mode must hard-block online update");
    assert!(
        matches!(online_err, S8Error::OfflineModeBlocked),
        "expected OfflineModeBlocked, got {online_err:?}"
    );

    let check_err = updater
        .check_manifest_online(&offline_cfg)
        .expect_err("offline_mode must hard-block manifest check");
    assert!(
        matches!(check_err, S8Error::OfflineModeBlocked),
        "expected OfflineModeBlocked, got {check_err:?}"
    );

    // Local air-gapped folder import still works with full cryptographic verification!
    let (_tmp, packed) = pack_synthetic_bundle(
        keypair.signing_key(),
        SyntheticBundleSpec {
            db_version: 1010,
            hashes_text: "",
            yara_rule_text: "",
            whitelist_text: "",
            bundle_url_base: "https://updates.studio0808.dev/guard",
            min_app: "0.1.0",
            latest_app: "0.1.0",
        },
    );
    let res = updater
        .apply_from_local_dir(packed.manifest_path.parent().expect("dir"), Some(&engine))
        .expect("air-gapped local dir import must succeed");
    assert_eq!(res.new_db_version, 1010);
}

#[test]
fn zstd_decompression_bomb_and_tar_slip_rejected() {
    // 1. Decompression bomb: 24 MiB of zeros inside a tar compresses to a few KiB (>1000:1 ratio).
    let mut bomb_tar = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut bomb_tar);
        let zeros = vec![0u8; 24 * 1024 * 1024];
        let mut header = tar::Header::new_gnu();
        header.set_size(zeros.len() as u64);
        header.set_mode(0o644);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_cksum();
        builder
            .append_data(&mut header, "hashes.txt", zeros.as_slice())
            .expect("append bomb data");
        builder.finish().expect("finish bomb tar");
    }
    let compressed_bomb =
        zstd::stream::encode_all(bomb_tar.as_slice(), 3).expect("zstd compress bomb");
    assert!(
        compressed_bomb.len() < 128 * 1024,
        "bomb should compress very small"
    );
    let bomb_sha = hash_bytes(&compressed_bomb).to_hex();

    let bomb_err = extract_verified_bundle(&compressed_bomb, &bomb_sha, BundleLimits::default())
        .expect_err("zstd bomb must be rejected");
    assert!(
        matches!(bomb_err, S8Error::ArchiveBombDetected { .. }),
        "expected ArchiveBombDetected, got {bomb_err:?}"
    );

    // 2. Tar-Slip traversal entry (`../evil.yar`).
    let mut slip_tar = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut slip_tar);
        let data = b"rule evil { condition: true }";
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_entry_type(tar::EntryType::Regular);
        // Write raw path bytes directly to bypass tar::Builder's client-side path check.
        let path_bytes = b"../evil.yar";
        let raw_hdr = header.as_old_mut();
        raw_hdr.name[..path_bytes.len()].copy_from_slice(path_bytes);
        header.set_cksum();
        builder
            .append(&header, data.as_slice())
            .expect("append slip entry");
        builder.finish().expect("finish slip tar");
    }
    let compressed_slip =
        zstd::stream::encode_all(slip_tar.as_slice(), 3).expect("zstd compress slip");
    let slip_sha = hash_bytes(&compressed_slip).to_hex();
    let slip_err = extract_verified_bundle(&compressed_slip, &slip_sha, BundleLimits::default())
        .expect_err("tar-slip must be rejected");
    assert!(
        matches!(slip_err, S8Error::ArchiveBombDetected { .. }),
        "expected ArchiveBombDetected for Tar-Slip, got {slip_err:?}"
    );

    // 3. Disallowed symlink entry inside tar.
    let mut symlink_tar = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut symlink_tar);
        let mut header = tar::Header::new_gnu();
        header.set_size(0);
        header.set_mode(0o777);
        header.set_entry_type(tar::EntryType::Symlink);
        header
            .set_link_name("C:/Windows/System32/cmd.exe")
            .expect("set link name");
        header.set_cksum();
        builder
            .append_link(&mut header, "rules.yar", "C:/Windows/System32/cmd.exe")
            .expect("append symlink");
        builder.finish().expect("finish symlink tar");
    }
    let compressed_sym =
        zstd::stream::encode_all(symlink_tar.as_slice(), 3).expect("zstd compress sym");
    let sym_sha = hash_bytes(&compressed_sym).to_hex();
    let sym_err = extract_verified_bundle(&compressed_sym, &sym_sha, BundleLimits::default())
        .expect_err("symlink entry in bundle must be rejected");
    assert!(
        matches!(sym_err, S8Error::ArchiveBombDetected { .. }),
        "expected ArchiveBombDetected for symlink entry, got {sym_err:?}"
    );
}

#[test]
fn wrong_key_base64_sig_and_official_key_invariants() {
    // Built-in official public key must parse cleanly and not be a weak small-order point.
    let official = official_verifying_key().expect("official verifying key must be valid");
    assert!(!official.is_weak());

    let kp_a = GeneratedKeypair::generate();
    let kp_b = GeneratedKeypair::generate();
    let msg = br#"{"db_version": 42}"#;
    let sig_hex = sign_bytes_hex(kp_a.signing_key(), msg);

    // Valid key verifies cleanly.
    verify_manifest_signature(&kp_a.verifying_key(), msg, &sig_hex).expect("valid hex sig");

    // Wrong key fails with SignatureInvalid.
    let err_wrong = verify_manifest_signature(&kp_b.verifying_key(), msg, &sig_hex)
        .expect_err("wrong key must fail");
    assert!(matches!(err_wrong, S8Error::SignatureInvalid { .. }));

    // Base64-encoded 64-byte signature is also accepted cleanly.
    let sig_raw: Vec<u8> = (0..sig_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&sig_hex[i..i + 2], 16).expect("hex byte"))
        .collect();
    let sig_b64 = encode_std_base64(&sig_raw);
    verify_manifest_signature(&kp_a.verifying_key(), msg, &sig_b64).expect("valid base64 sig");

    // Non-canonical malleable signature (S + L, where L is Ed25519 subgroup order) MUST be
    // rejected by `verify_strict`.
    let mut malleable = sig_raw.clone();
    // Curve25519 group order L in little-endian:
    // 2^252 + 27742317777372353535851937790883648493
    const ED25519_L_LE: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    let mut carry: u16 = 0;
    for i in 0..32 {
        let sum = u16::from(malleable[32 + i]) + u16::from(ED25519_L_LE[i]) + carry;
        malleable[32 + i] = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    let malleable_hex: String = malleable.iter().map(|b| format!("{b:02x}")).collect();
    let malleability_err = verify_manifest_signature(&kp_a.verifying_key(), msg, &malleable_hex)
        .expect_err("malleable non-canonical signature must be rejected by verify_strict");
    assert!(matches!(malleability_err, S8Error::SignatureInvalid { .. }));
}

#[cfg(windows)]
#[test]
fn windows_ntfs_junction_update_dir_blocked() {
    use std::process::Command;

    let keypair = GeneratedKeypair::generate();
    let (_pack_tmp, packed) = pack_synthetic_bundle(
        keypair.signing_key(),
        SyntheticBundleSpec {
            db_version: 1050,
            hashes_text: "",
            yara_rule_text: "",
            whitelist_text: "",
            bundle_url_base: "https://updates.studio0808.dev/guard",
            min_app: "0.1.0",
            latest_app: "0.1.0",
        },
    );
    let real_bundle_dir = packed.manifest_path.parent().expect("bundle dir");

    let junction_root = tempdir().expect("junction root");
    let junction_dir = junction_root.path().join("bundle_junction");

    let status = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            junction_dir.to_str().expect("utf8"),
            real_bundle_dir.to_str().expect("utf8"),
        ])
        .status()
        .expect("run mklink /J");
    assert!(status.success(), "mklink /J must succeed on Windows NTFS");

    let state_dir = tempdir().expect("state dir");
    let updater = SignatureUpdater::with_verifying_key(state_dir.path(), keypair.verifying_key())
        .expect("create updater");

    let err = updater
        .apply_from_local_dir(&junction_dir, None)
        .expect_err("NTFS junction local update dir must be blocked");
    assert!(
        matches!(err, S8Error::ReparsePointBlocked { .. }),
        "expected ReparsePointBlocked, got {err:?}"
    );
}

#[test]
fn online_loopback_http_update_hot_reload_and_semver_check() {
    let keypair = GeneratedKeypair::generate();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let base_url = format!("http://127.0.0.1:{}", addr.port());

    let online_payload = b"Studio0808-Online-HTTP-HotReload-Payload-v2001";
    let online_hex = hash_bytes(online_payload).to_hex();

    let (_pack_tmp, packed) = pack_synthetic_bundle(
        keypair.signing_key(),
        SyntheticBundleSpec {
            db_version: 2001,
            hashes_text: &format!("{online_hex}|Trojan.Online.v2001|critical\n"),
            yara_rule_text: "",
            whitelist_text: "",
            bundle_url_base: &base_url,
            min_app: "0.2.0",
            latest_app: "0.3.0",
        },
    );

    let mut routes: HashMap<String, Vec<u8>> = HashMap::new();
    routes.insert(
        format!("/{MANIFEST_FILENAME}"),
        fs::read(&packed.manifest_path).expect("read manifest"),
    );
    routes.insert(
        format!("/{MANIFEST_SIG_FILENAME}"),
        fs::read(&packed.signature_path).expect("read sig"),
    );
    routes.insert(
        format!("/{}", packed.manifest.bundle_filename()),
        fs::read(&packed.bundle_path).expect("read bundle"),
    );

    // Serve 3 HTTP requests (manifest, sig, bundle) on a background thread.
    let server = thread::spawn(move || {
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut req_buf = [0u8; 4096];
            let n = stream.read(&mut req_buf).unwrap_or(0);
            let req_text = String::from_utf8_lossy(&req_buf[..n]);
            let path = req_text
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or("/");

            if let Some(body) = routes.get(path) {
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(body);
            } else {
                let _ = stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
            let _ = stream.flush();
        }
    });

    let engine = make_test_engine();
    assert_eq!(
        engine.scan_bytes(online_payload, "online.bin").verdict,
        ScanVerdict::Clean
    );

    let state_dir = tempdir().expect("state dir");
    let updater = SignatureUpdater::with_verifying_key(state_dir.path(), keypair.verifying_key())
        .expect("create updater")
        .with_current_app_version("0.1.0");

    let cfg = AppConfig {
        offline_mode: false,
        update_manifest_url: format!("{base_url}/{MANIFEST_FILENAME}"),
        ..AppConfig::default()
    };

    let result = updater
        .check_and_apply_online(&cfg, Some(&engine))
        .expect("online loopback update must succeed");

    server.join().expect("server thread join");

    assert_eq!(result.new_db_version, 2001);
    assert!(result.app_version_check.update_available);
    assert!(result.app_version_check.upgrade_required);
    assert_eq!(result.app_version_check.latest_version, "0.3.0");
    assert_eq!(result.app_version_check.min_supported_version, "0.2.0");

    // Verify SemVer check directly when already on latest version.
    let up_to_date = check_app_version(&result.manifest, "0.3.0").expect("check app version");
    assert!(!up_to_date.update_available);
    assert!(!up_to_date.upgrade_required);

    // Hot-reloaded engine detects the newly fetched malicious hash immediately!
    assert_eq!(
        engine.scan_bytes(online_payload, "online.bin").verdict,
        ScanVerdict::Malicious {
            threat_name: "Trojan.Online.v2001".to_string(),
            severity: ThreatSeverity::Critical,
            source: DetectionSource::HashExact,
        }
    );
}

fn encode_std_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let (chunks, rem) = input.as_chunks::<3>();
    for chunk in chunks {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
    }
    if rem.len() == 1 {
        let n = (rem[0] as u32) << 16;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push_str("==");
    } else if rem.len() == 2 {
        let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push('=');
    }
    out
}
