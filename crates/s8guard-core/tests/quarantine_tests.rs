// SPDX-License-Identifier: MPL-2.0

//! Integration tests for FC-05: ChaCha20-Poly1305 encrypted quarantine vault,
//! SQLite index, crash-safe rollback, anti-overwrite / SafeRename restore,
//! Local Exclusions, and real Windows NTFS Junction anti-LPE protection.

use std::fs::{self, File};
use std::io;
use std::path::Path;

use s8guard_core::{
    decode_hex, hash_bytes, QuarantineConfig, QuarantineVault, RestoreCollisionPolicy,
    RestoreOptions, QUARANTINE_INDEX_FILENAME, S8Q_AUTH_TAG_LEN, S8Q_FILE_EXTENSION,
    S8Q_FORMAT_VERSION, S8Q_HEADER_LEN, S8Q_MAGIC, S8Q_MIN_FILE_LEN, VAULT_KEY_FILENAME,
};
use s8guard_pal::{PlatformSecurity, SignatureTrust, StdTestPlatform};
use s8guard_types::{IpcResponse, S8Error, ThreatSeverity};
use tempfile::tempdir;

/// Wrapper platform that delegates reads/checks to `StdTestPlatform` but fails
/// `safe_extract_and_delete` to verify crash-safe rollback of `.s8q` + SQLite.
struct FailingDeletePlatform {
    inner: StdTestPlatform,
}

impl FailingDeletePlatform {
    fn new() -> Self {
        Self {
            inner: StdTestPlatform::new(),
        }
    }
}

impl PlatformSecurity for FailingDeletePlatform {
    fn is_reparse_or_symlink(&self, path: &Path) -> Result<bool, S8Error> {
        self.inner.is_reparse_or_symlink(path)
    }

    fn open_safe_readonly(&self, path: &Path) -> Result<File, S8Error> {
        self.inner.open_safe_readonly(path)
    }

    fn verify_code_signature(&self, path: &Path) -> Result<SignatureTrust, S8Error> {
        self.inner.verify_code_signature(path)
    }

    fn safe_extract_and_delete(&self, target_path: &Path) -> Result<Vec<u8>, S8Error> {
        Err(S8Error::FileLocked {
            path: target_path.to_path_buf(),
        })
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

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn full_lifecycle_quarantine_and_restore_round_trip() {
    let work = tempdir().expect("create tempdir");
    let vault_dir = work.path().join("vault");
    let sample_dir = work.path().join("downloads");
    fs::create_dir_all(&sample_dir).expect("create downloads dir");

    let sample_path = sample_dir.join("suspect_loader.exe");
    let marker = b"SYNTHETIC-QUARANTINE-MARKER-STUDIO0808-NOT-MALWARE";
    let mut payload = Vec::new();
    payload.extend_from_slice(b"HEADER-BYTES-");
    payload.extend_from_slice(marker);
    payload.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x11, 0x22, 0x33]);
    fs::write(&sample_path, &payload).expect("write sample");
    let expected_sha256 = hash_bytes(&payload).to_hex();

    let pal = StdTestPlatform::new();
    let vault = QuarantineVault::open(&vault_dir).expect("open quarantine vault");

    // Vault key and SQLite index must be initialized.
    assert!(vault_dir.join(VAULT_KEY_FILENAME).is_file());
    assert!(vault_dir.join(QUARANTINE_INDEX_FILENAME).is_file());

    let entry = vault
        .quarantine_file(
            &pal,
            &sample_path,
            "Trojan.Test.Synthetic",
            ThreatSeverity::Critical,
        )
        .expect("quarantine sample");

    // Original file must be removed; encrypted `.s8q` must exist without `.exe`.
    assert!(!sample_path.exists());
    assert_eq!(entry.original_path, sample_path);
    assert_eq!(entry.sha256, expected_sha256);
    assert_eq!(entry.threat_name, "Trojan.Test.Synthetic");
    assert_eq!(entry.original_size_bytes, payload.len() as u64);

    let s8q_path = vault.vault_file_path(entry.id);
    assert!(s8q_path.is_file());
    assert_eq!(
        s8q_path.extension().and_then(|e| e.to_str()),
        Some(S8Q_FILE_EXTENSION)
    );

    let sealed_bytes = fs::read(&s8q_path).expect("read .s8q");
    assert_eq!(&sealed_bytes[..4], &S8Q_MAGIC);
    assert_eq!(sealed_bytes[4], S8Q_FORMAT_VERSION);
    assert_eq!(
        sealed_bytes.len(),
        S8Q_HEADER_LEN + payload.len() + S8Q_AUTH_TAG_LEN
    );
    assert!(
        !contains_subslice(&sealed_bytes, marker),
        "encrypted .s8q file must never contain plaintext signature marker"
    );

    // Verify IPC compatibility directly with `s8guard_types::IpcResponse`.
    let ipc_resp = IpcResponse::Quarantined {
        entry: entry.clone(),
    };
    let encoded = ipc_resp.to_ndjson_line().expect("encode IPC response");
    let decoded = IpcResponse::from_ndjson_line(&encoded).expect("decode IPC response");
    assert_eq!(ipc_resp, decoded);

    // SQLite index & severity persisted; re-opening vault preserves key and metadata.
    assert_eq!(vault.count_entries().expect("count"), 1);
    assert_eq!(
        vault.get_entry_severity(entry.id).expect("severity"),
        Some(ThreatSeverity::Critical)
    );
    drop(vault);

    let reopened = QuarantineVault::open(&vault_dir).expect("reopen vault");
    let listed = reopened.list_entries().expect("list entries");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0], entry);
    reopened
        .verify_entry_integrity(entry.id)
        .expect("integrity check after reopen");

    // Restore back to original path and record Local Exclusion.
    let restored = reopened
        .restore_file(
            &pal,
            entry.id,
            RestoreOptions::default().with_local_exclusion("Confirmed false positive"),
        )
        .expect("restore sample");

    assert_eq!(restored.restored_path, sample_path);
    assert_eq!(restored.entry, entry);
    assert!(restored.added_to_exclusions);

    // Byte-for-byte & SHA-256 verification.
    let restored_bytes = fs::read(&sample_path).expect("read restored file");
    assert_eq!(restored_bytes, payload);
    assert_eq!(hash_bytes(&restored_bytes).to_hex(), expected_sha256);

    // Vault file and index record must be cleaned up.
    assert!(!s8q_path.exists());
    assert_eq!(reopened.count_entries().expect("count after restore"), 0);
    assert!(reopened
        .get_entry(entry.id)
        .expect("get after restore")
        .is_none());

    // Local exclusion must be active both in RAM and after reopening.
    assert!(reopened
        .is_locally_excluded(&expected_sha256)
        .expect("check exclusion"));
    let digest = decode_hex(&expected_sha256).expect("decode hex");
    assert!(reopened
        .is_digest_locally_excluded(&digest)
        .expect("check digest exclusion"));

    drop(reopened);
    let reopened_again = QuarantineVault::open(&vault_dir).expect("reopen vault again");
    assert!(reopened_again
        .is_digest_locally_excluded(&digest)
        .expect("persisted exclusion"));
}

#[test]
fn aead_bit_flip_tamper_is_rejected_across_header_nonce_ciphertext_and_tag() {
    let work = tempdir().expect("create tempdir");
    let vault = QuarantineVault::open(&work.path().join("vault")).expect("open vault");
    let pal = StdTestPlatform::new();

    let sample_path = work.path().join("tamper_target.bin");
    let payload = b"AEAD-INTEGRITY-PROTECTED-QUARANTINE-PAYLOAD-1234567890";
    fs::write(&sample_path, payload).expect("write sample");

    let entry = vault
        .quarantine_file(&pal, &sample_path, "Heur.Test.Tamper", ThreatSeverity::High)
        .expect("quarantine sample");
    let s8q_path = vault.vault_file_path(entry.id);
    let original_s8q = fs::read(&s8q_path).expect("read .s8q");

    // Flip 1 bit in magic, version, nonce, ciphertext, and Poly1305 authentication tag.
    let tamper_offsets = [
        ("magic", 0usize),
        ("version", 4usize),
        ("nonce", 10usize),
        ("ciphertext", S8Q_HEADER_LEN + 5),
        ("poly1305_tag", original_s8q.len() - 1),
    ];

    for (label, offset) in tamper_offsets {
        let mut tampered = original_s8q.clone();
        tampered[offset] ^= 0x01;
        fs::write(&s8q_path, &tampered).expect("write tampered .s8q");

        let err = vault
            .restore_file(&pal, entry.id, RestoreOptions::default())
            .expect_err(&format!("bit flip in {label} must fail restore"));
        assert!(
            matches!(err, S8Error::SignatureInvalid { .. }),
            "bit flip in {label} returned unexpected error: {err:?}"
        );
        assert!(
            !sample_path.exists(),
            "tampered restore ({label}) must never write output file"
        );
    }

    // Restoring the untouched `.s8q` still succeeds because failed restores preserve vault state.
    fs::write(&s8q_path, &original_s8q).expect("restore untampered .s8q");
    let restored = vault
        .restore_file(&pal, entry.id, RestoreOptions::default())
        .expect("restore untampered entry");
    assert_eq!(fs::read(&restored.restored_path).expect("read"), payload);
}

#[test]
fn aead_uuid_aad_prevents_swapping_vault_files_between_entries() {
    let work = tempdir().expect("create tempdir");
    let vault = QuarantineVault::open(&work.path().join("vault")).expect("open vault");
    let pal = StdTestPlatform::new();

    let path_a = work.path().join("sample_a.bin");
    let path_b = work.path().join("sample_b.bin");
    let payload_a = b"PAYLOAD-ALPHA-AAA";
    let payload_b = b"PAYLOAD-BETA-BBB";
    fs::write(&path_a, payload_a).expect("write a");
    fs::write(&path_b, payload_b).expect("write b");

    let entry_a = vault
        .quarantine_file(&pal, &path_a, "Test.Alpha", ThreatSeverity::Medium)
        .expect("quarantine a");
    let entry_b = vault
        .quarantine_file(&pal, &path_b, "Test.Beta", ThreatSeverity::Medium)
        .expect("quarantine b");

    let s8q_a_path = vault.vault_file_path(entry_a.id);
    let s8q_b_path = vault.vault_file_path(entry_b.id);
    let bytes_a = fs::read(&s8q_a_path).expect("read a");
    let bytes_b = fs::read(&s8q_b_path).expect("read b");

    // Independent random 96-bit nonces must differ between quarantined files.
    assert_ne!(&bytes_a[5..S8Q_HEADER_LEN], &bytes_b[5..S8Q_HEADER_LEN]);

    // Attacker swaps the two `.s8q` files on disk.
    fs::write(&s8q_a_path, &bytes_b).expect("overwrite a with b");
    fs::write(&s8q_b_path, &bytes_a).expect("overwrite b with a");

    // Both restores MUST fail because entry UUID is cryptographically bound in AAD.
    let err_a = vault
        .restore_file(&pal, entry_a.id, RestoreOptions::default())
        .expect_err("swapped .s8q must fail AAD check for entry_a");
    assert!(matches!(err_a, S8Error::SignatureInvalid { .. }));
    assert!(!path_a.exists());

    let err_b = vault
        .restore_file(&pal, entry_b.id, RestoreOptions::default())
        .expect_err("swapped .s8q must fail AAD check for entry_b");
    assert!(matches!(err_b, S8Error::SignatureInvalid { .. }));
    assert!(!path_b.exists());
}

#[test]
fn crash_safe_rollback_when_original_delete_fails() {
    let work = tempdir().expect("create tempdir");
    let vault_dir = work.path().join("vault");
    let vault = QuarantineVault::open(&vault_dir).expect("open vault");
    let failing_pal = FailingDeletePlatform::new();

    let sample_path = work.path().join("locked_sample.bin");
    let original_bytes = b"USER-FILE-THAT-MUST-NEVER-BE-LOST";
    fs::write(&sample_path, original_bytes).expect("write sample");

    let err = vault
        .quarantine_file(
            &failing_pal,
            &sample_path,
            "Trojan.Test.Locked",
            ThreatSeverity::High,
        )
        .expect_err("delete failure must abort quarantine");

    assert!(matches!(err, S8Error::FileLocked { .. }));
    // Original file remains intact.
    assert_eq!(
        fs::read(&sample_path).expect("read original"),
        original_bytes
    );
    // SQLite index was rolled back cleanly.
    assert_eq!(vault.count_entries().expect("count"), 0);
    // No orphaned `.s8q` file left in vault directory.
    let leftover_s8q: Vec<_> = fs::read_dir(&vault_dir)
        .expect("read vault dir")
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some(S8Q_FILE_EXTENSION))
        .collect();
    assert!(
        leftover_s8q.is_empty(),
        "rollback must delete orphaned .s8q files, found: {leftover_s8q:?}"
    );
}

#[test]
fn restore_refuses_overwrite_by_default_and_supports_safe_rename() {
    let work = tempdir().expect("create tempdir");
    let vault = QuarantineVault::open(&work.path().join("vault")).expect("open vault");
    let pal = StdTestPlatform::new();

    let original_path = work.path().join("helper.dll");
    let quarantined_payload = b"QUARANTINED-HELPER-BYTES";
    fs::write(&original_path, quarantined_payload).expect("write original");

    let entry = vault
        .quarantine_file(&pal, &original_path, "PUA.Test.Helper", ThreatSeverity::Low)
        .expect("quarantine");

    // Simulate a new file now occupying the original path.
    let existing_payload = b"NEW-LEGITIMATE-SYSTEM-DLL";
    fs::write(&original_path, existing_payload).expect("plant existing file");

    // Default policy refuses overwrite and keeps vault entry intact.
    let err = vault
        .restore_file(&pal, entry.id, RestoreOptions::default())
        .expect_err("default restore must refuse overwrite");
    assert!(matches!(
        err,
        S8Error::Io(ref io_err) if io_err.kind() == io::ErrorKind::AlreadyExists
    ));
    assert_eq!(
        fs::read(&original_path).expect("read existing"),
        existing_payload
    );
    assert_eq!(vault.count_entries().expect("vault entry kept"), 1);

    // Plant `helper.restored.dll` as well to exercise numbered SafeRename fallback.
    let first_renamed = work.path().join("helper.restored.dll");
    fs::write(&first_renamed, b"FIRST-RESTORED-OCCUPIED").expect("plant first renamed");

    let restored = vault
        .restore_file(
            &pal,
            entry.id,
            RestoreOptions::default().with_collision_policy(RestoreCollisionPolicy::SafeRename),
        )
        .expect("SafeRename restore must succeed alongside existing files");

    assert_eq!(
        restored.restored_path,
        work.path().join("helper.restored.2.dll")
    );
    assert_eq!(
        fs::read(&restored.restored_path).expect("read restored"),
        quarantined_payload
    );
    assert_eq!(
        fs::read(&original_path).expect("existing untouched"),
        existing_payload
    );
    assert_eq!(
        fs::read(&first_renamed).expect("first renamed untouched"),
        b"FIRST-RESTORED-OCCUPIED"
    );
    assert_eq!(vault.count_entries().expect("count after safe rename"), 0);
}

#[test]
fn custom_destination_restore_permanent_delete_and_empty_file_support() {
    let work = tempdir().expect("create tempdir");
    let vault = QuarantineVault::open(&work.path().join("vault")).expect("open vault");
    let pal = StdTestPlatform::new();

    // Empty (0-byte) file round-trip.
    let empty_path = work.path().join("empty.dat");
    fs::write(&empty_path, b"").expect("write empty");
    let empty_entry = vault
        .quarantine_file(&pal, &empty_path, "Test.Empty", ThreatSeverity::Low)
        .expect("quarantine empty");
    let empty_s8q = fs::read(vault.vault_file_path(empty_entry.id)).expect("read empty s8q");
    assert_eq!(empty_s8q.len(), S8Q_MIN_FILE_LEN);

    let custom_dir = work.path().join("custom_recovery");
    fs::create_dir_all(&custom_dir).expect("create custom recovery dir");
    let custom_dest = custom_dir.join("recovered_empty.dat");
    let restored = vault
        .restore_file(
            &pal,
            empty_entry.id,
            RestoreOptions::default().with_destination(&custom_dest),
        )
        .expect("restore to custom dest");
    assert_eq!(restored.restored_path, custom_dest);
    assert_eq!(fs::read(&custom_dest).expect("read restored empty"), b"");

    // Permanent delete removes both `.s8q` and SQLite row.
    let doomed_path = work.path().join("doomed.bin");
    fs::write(&doomed_path, b"DESTROY-ME").expect("write doomed");
    let doomed_entry = vault
        .quarantine_file(
            &pal,
            &doomed_path,
            "Trojan.Test.Doomed",
            ThreatSeverity::High,
        )
        .expect("quarantine doomed");
    let doomed_s8q = vault.vault_file_path(doomed_entry.id);
    assert!(doomed_s8q.is_file());

    let deleted = vault
        .delete_entry(doomed_entry.id)
        .expect("permanently delete");
    assert_eq!(deleted, doomed_entry);
    assert!(!doomed_s8q.exists());
    assert_eq!(vault.count_entries().expect("count"), 0);
}

#[test]
fn max_file_size_limit_and_local_exclusions_crud() {
    let work = tempdir().expect("create tempdir");
    assert!(matches!(
        QuarantineVault::open_with_config(
            &work.path().join("bad_vault"),
            QuarantineConfig {
                max_file_size_mb: 0
            }
        ),
        Err(S8Error::InvalidConfig(_))
    ));

    let vault = QuarantineVault::open_with_config(
        &work.path().join("vault"),
        QuarantineConfig {
            max_file_size_mb: 1,
        },
    )
    .expect("open 1 MiB vault");
    let pal = StdTestPlatform::new();

    let huge_path = work.path().join("over_limit.bin");
    let over_limit = vec![0x42u8; 1024 * 1024 + 1];
    fs::write(&huge_path, &over_limit).expect("write oversized file");

    let err = vault
        .quarantine_file(&pal, &huge_path, "Test.Oversized", ThreatSeverity::Medium)
        .expect_err("oversized file must be rejected");
    assert!(matches!(
        err,
        S8Error::FileTooLarge {
            size_bytes: 1_048_577,
            max_bytes: 1_048_576
        }
    ));
    assert!(huge_path.exists());
    assert_eq!(vault.count_entries().expect("count"), 0);

    // Local Exclusions CRUD & validation.
    let valid_hex_upper = "AA".repeat(32);
    let valid_hex_lower = "aa".repeat(32);
    assert!(vault
        .add_local_exclusion("not-a-sha256", "bad", None)
        .is_err());

    let added = vault
        .add_local_exclusion(&valid_hex_upper, "Trusted internal tool", Some(&huge_path))
        .expect("add exclusion");
    assert_eq!(added.sha256, valid_hex_lower);
    assert!(vault
        .is_locally_excluded(&valid_hex_lower)
        .expect("excluded"));
    assert_eq!(vault.list_local_exclusions().expect("list").len(), 1);

    assert!(vault
        .remove_local_exclusion(&valid_hex_upper)
        .expect("remove exclusion"));
    assert!(!vault
        .is_locally_excluded(&valid_hex_lower)
        .expect("no longer excluded"));
    assert!(!vault
        .remove_local_exclusion(&valid_hex_lower)
        .expect("second remove returns false"));
}

#[test]
fn concurrent_quarantine_and_exclusion_access() {
    use std::sync::Arc;
    use std::thread;

    let work = tempdir().expect("create tempdir");
    let vault = Arc::new(QuarantineVault::open(&work.path().join("vault")).expect("open vault"));

    let mut handles = Vec::new();
    for i in 0..6usize {
        let vault_clone = Arc::clone(&vault);
        let sample_path = work.path().join(format!("thread_sample_{i}.bin"));
        let payload = format!("THREAD-SAFE-QUARANTINE-SAMPLE-{i}-PAYLOAD").into_bytes();
        fs::write(&sample_path, &payload).expect("write thread sample");

        handles.push(thread::spawn(move || {
            let pal = StdTestPlatform::new();
            let entry = vault_clone
                .quarantine_file(
                    &pal,
                    &sample_path,
                    &format!("Test.Concurrent.{i}"),
                    ThreatSeverity::Medium,
                )
                .expect("concurrent quarantine");
            vault_clone
                .verify_entry_integrity(entry.id)
                .expect("concurrent verify");
            let restored = vault_clone
                .restore_file(
                    &pal,
                    entry.id,
                    RestoreOptions::default().with_local_exclusion("Concurrent test restore"),
                )
                .expect("concurrent restore");
            assert_eq!(fs::read(&restored.restored_path).expect("read"), payload);
            assert!(vault_clone
                .is_locally_excluded(&entry.sha256)
                .expect("check exclusion"));
        }));
    }

    for handle in handles {
        handle.join().expect("worker thread panicked");
    }

    assert_eq!(vault.count_entries().expect("final count"), 0);
    assert_eq!(
        vault
            .list_local_exclusions()
            .expect("final exclusions")
            .len(),
        6
    );
}

#[cfg(windows)]
mod windows_anti_junction {
    use std::fs;
    use std::path::Path;
    use std::process::Command;

    use s8guard_core::{hash_bytes, QuarantineVault, RestoreCollisionPolicy, RestoreOptions};
    use s8guard_pal_win::WindowsPlatform;
    use s8guard_types::{S8Error, ThreatSeverity};
    use tempfile::tempdir;

    fn make_junction(link: &Path, target: &Path) {
        let output = Command::new("cmd")
            .arg("/C")
            .arg("mklink")
            .arg("/J")
            .arg(link)
            .arg(target)
            .output()
            .expect("spawn cmd.exe for mklink /J");
        assert!(
            output.status.success(),
            "mklink /J failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn windows_platform_blocks_ntfs_junction_restore_and_quarantine() {
        let root = tempdir().expect("create tempdir");
        let vault_dir = root.path().join("vault");
        let protected_dir = root.path().join("protected_system32");
        let staging_dir = root.path().join("staging");
        let recovery_dir = root.path().join("clean_recovery");

        fs::create_dir_all(&protected_dir).expect("create protected dir");
        fs::create_dir_all(&staging_dir).expect("create staging dir");
        fs::create_dir_all(&recovery_dir).expect("create recovery dir");

        let protected_dll = protected_dir.join("kernel_like.dll");
        let protected_bytes = b"STUDIO0808-PROTECTED-SYSTEM32-DO-NOT-OVERWRITE";
        fs::write(&protected_dll, protected_bytes).expect("write protected dll");

        let staged_sample = staging_dir.join("suspect_app.bin");
        let sample_bytes = b"STUDIO0808-STAGED-QUARANTINE-TEST-PAYLOAD";
        fs::write(&staged_sample, sample_bytes).expect("write staged sample");
        let expected_sha256 = hash_bytes(sample_bytes).to_hex();

        let pal = WindowsPlatform::new();
        let vault = QuarantineVault::open(&vault_dir).expect("open vault");

        // Step 1: Legitimately quarantine the staged file via real WindowsPlatform.
        let entry = vault
            .quarantine_file(
                &pal,
                &staged_sample,
                "Trojan.Test.WinJunction",
                ThreatSeverity::High,
            )
            .expect("quarantine staged file on WindowsPlatform");
        assert!(!staged_sample.exists());
        assert_eq!(vault.count_entries().expect("count"), 1);

        // Step 2: Attacker replaces original parent directory (`staging`) with an NTFS
        // Directory Junction pointing to `protected_system32`.
        fs::remove_dir(&staging_dir).expect("remove empty staging dir");
        make_junction(&staging_dir, &protected_dir);

        // Step 3: Attempting to restore back to original path MUST be blocked with
        // `ReparsePointBlocked`, writing nothing into `protected_system32` and keeping
        // the quarantined entry safely in the vault.
        let restore_err = vault
            .restore_file(&pal, entry.id, RestoreOptions::default())
            .expect_err("restore through NTFS junction must be blocked");
        assert!(
            matches!(restore_err, S8Error::ReparsePointBlocked { .. }),
            "expected ReparsePointBlocked, got: {restore_err:?}"
        );
        assert!(!protected_dir.join("suspect_app.bin").exists());
        assert_eq!(
            fs::read(&protected_dll).expect("protected dll intact"),
            protected_bytes
        );
        assert_eq!(vault.count_entries().expect("vault entry preserved"), 1);

        // Step 4: Even with custom destination targeting an existing file behind the
        // junction AND `SafeRename` enabled, WindowsPlatform MUST report
        // `ReparsePointBlocked` and never create a renamed file in `protected_system32`.
        let custom_junction_err = vault
            .restore_file(
                &pal,
                entry.id,
                RestoreOptions::default()
                    .with_destination(staging_dir.join("kernel_like.dll"))
                    .with_collision_policy(RestoreCollisionPolicy::SafeRename),
            )
            .expect_err("custom SafeRename restore through NTFS junction must be blocked");
        assert!(
            matches!(custom_junction_err, S8Error::ReparsePointBlocked { .. }),
            "expected ReparsePointBlocked, got: {custom_junction_err:?}"
        );
        assert!(!protected_dir.join("kernel_like.restored.dll").exists());
        assert_eq!(
            fs::read(&protected_dll).expect("protected dll still intact"),
            protected_bytes
        );

        // Step 5: Attempting to quarantine a file through the NTFS junction MUST also
        // be blocked without deleting `protected_system32/kernel_like.dll` or adding a
        // vault entry.
        let quarantine_junction_err = vault
            .quarantine_file(
                &pal,
                &staging_dir.join("kernel_like.dll"),
                "Fake.LPE.Attempt",
                ThreatSeverity::Critical,
            )
            .expect_err("quarantine through NTFS junction must be blocked");
        assert!(
            matches!(quarantine_junction_err, S8Error::ReparsePointBlocked { .. }),
            "expected ReparsePointBlocked, got: {quarantine_junction_err:?}"
        );
        assert_eq!(
            fs::read(&protected_dll).expect("protected dll untouched"),
            protected_bytes
        );
        assert_eq!(vault.count_entries().expect("count unchanged"), 1);

        // Step 6: Restoring to a clean real directory via WindowsPlatform succeeds.
        let safe_dest = recovery_dir.join("suspect_app.bin");
        let restored = vault
            .restore_file(
                &pal,
                entry.id,
                RestoreOptions::default().with_destination(&safe_dest),
            )
            .expect("restore to clean real directory succeeds");
        assert_eq!(restored.restored_path, safe_dest);
        let recovered = fs::read(&safe_dest).expect("read recovered");
        assert_eq!(recovered, sample_bytes);
        assert_eq!(hash_bytes(&recovered).to_hex(), expected_sha256);
        assert_eq!(
            vault.count_entries().expect("vault empty after recovery"),
            0
        );
    }

    #[test]
    fn windows_platform_blocks_opening_vault_through_ntfs_junction() {
        let root = tempdir().expect("create tempdir");
        let real_dir = root.path().join("real_target");
        fs::create_dir_all(&real_dir).expect("create real target");

        let junction_vault = root.path().join("vault_junction");
        make_junction(&junction_vault, &real_dir);

        let err = QuarantineVault::open(&junction_vault)
            .expect_err("opening vault on NTFS junction must be rejected");
        assert!(
            matches!(err, S8Error::ReparsePointBlocked { .. }),
            "expected ReparsePointBlocked, got: {err:?}"
        );
    }
}
