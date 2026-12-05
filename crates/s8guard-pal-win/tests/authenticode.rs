// SPDX-License-Identifier: MPL-2.0

//! Real-machine Authenticode tests: catalog-signed Windows binaries,
//! embedded signatures, unsigned files, and tamper detection.
//!
//! No malware is involved: tampering flips one byte of the DOS stub text of a
//! *copy* of a benign signed Microsoft DLL inside a temp directory.

#![cfg(windows)]

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use common::make_junction;
use s8guard_pal::{PlatformSecurity, SignatureTrust};
use s8guard_pal_win::WindowsPlatform;
use s8guard_types::S8Error;

fn system32() -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    PathBuf::from(root).join("System32")
}

fn assert_os_vendor(path: &Path) {
    let trust = WindowsPlatform::new()
        .verify_code_signature(path)
        .unwrap_or_else(|e| panic!("verify {}: {e:?}", path.display()));
    match trust {
        SignatureTrust::TrustedOsVendor { subject } => {
            assert!(
                subject.starts_with("Microsoft"),
                "unexpected OS vendor subject {subject:?}"
            );
        }
        other => panic!("{} expected TrustedOsVendor, got {other:?}", path.display()),
    }
}

#[test]
fn catalog_signed_system_binaries_are_trusted_os_vendor() {
    // These carry no embedded signature: trust comes from the system catalog.
    assert_os_vendor(&system32().join("kernel32.dll"));
    assert_os_vendor(&system32().join("cmd.exe"));
    let notepad = system32().join("notepad.exe");
    if notepad.exists() {
        assert_os_vendor(&notepad);
    }
}

#[test]
fn copied_catalog_signed_binary_is_still_recognised_by_hash() {
    let dir = tempfile::tempdir().expect("tempdir");
    let copy = dir.path().join("kernel32_copy.dll");
    fs::copy(system32().join("kernel32.dll"), &copy).expect("copy kernel32");
    assert_os_vendor(&copy);
}

#[test]
fn unsigned_temp_files_are_unsigned() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pal = WindowsPlatform::new();

    let text = dir.path().join("readme.txt");
    fs::write(&text, b"plain unsigned text file").expect("write");
    assert_eq!(
        pal.verify_code_signature(&text).expect("verify text"),
        SignatureTrust::Unsigned
    );

    // A real, well-formed but unsigned PE: this very test executable.
    let exe = dir.path().join("unsigned_copy.exe");
    fs::copy(std::env::current_exe().expect("current exe"), &exe).expect("copy test exe");
    assert_eq!(
        pal.verify_code_signature(&exe).expect("verify exe"),
        SignatureTrust::Unsigned
    );

    let empty = dir.path().join("empty.dll");
    fs::write(&empty, b"").expect("write empty");
    assert_eq!(
        pal.verify_code_signature(&empty).expect("verify empty"),
        SignatureTrust::Unsigned
    );
}

#[test]
fn missing_file_is_an_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    assert!(matches!(
        WindowsPlatform::new().verify_code_signature(&dir.path().join("nope.exe")),
        Err(S8Error::Io(_))
    ));
}

/// Parses the PE optional header and reports whether the security
/// (certificate table) data directory is non-empty: an embedded signature.
fn has_embedded_signature(header: &[u8]) -> bool {
    let read_u32 = |off: usize| -> Option<u32> {
        header
            .get(off..off + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let read_u16 = |off: usize| -> Option<u16> {
        header
            .get(off..off + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
    };
    if header.get(0..2) != Some(b"MZ") {
        return false;
    }
    let Some(pe) = read_u32(0x3C).map(|v| v as usize) else {
        return false;
    };
    if header.get(pe..pe + 4) != Some(b"PE\0\0") {
        return false;
    }
    let opt = pe + 24;
    let dir_base = match read_u16(opt) {
        Some(0x20B) => opt + 112,
        Some(0x10B) => opt + 96,
        _ => return false,
    };
    // IMAGE_DIRECTORY_ENTRY_SECURITY = 4; each entry is (rva, size).
    read_u32(dir_base + 4 * 8 + 4).is_some_and(|size| size > 0)
}

/// Finds a small System32 DLL with an *embedded* Microsoft signature.
fn find_embedded_signed_system_dll() -> PathBuf {
    let pal = WindowsPlatform::new();
    let mut entries: Vec<PathBuf> = fs::read_dir(system32())
        .expect("list System32")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("dll")))
        .collect();
    entries.sort();

    for path in entries {
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if !(8 * 1024..=1024 * 1024).contains(&meta.len()) {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        if !has_embedded_signature(&bytes[..bytes.len().min(4096)]) {
            continue;
        }
        if matches!(
            pal.verify_code_signature(&path),
            Ok(SignatureTrust::TrustedOsVendor { .. })
        ) {
            return path;
        }
    }
    panic!("no embedded-signed Microsoft DLL found in System32");
}

#[test]
fn embedded_signature_is_trusted_and_tampering_is_detected() {
    let source = find_embedded_signed_system_dll();
    let dir = tempfile::tempdir().expect("tempdir");
    let copy = dir.path().join("embedded_signed_copy.dll");
    fs::copy(&source, &copy).expect("copy signed dll");

    // The untouched copy verifies through its embedded signature.
    assert_os_vendor(&copy);

    // Flip one byte of the DOS stub message ("This program cannot be run..."),
    // which is covered by the Authenticode digest.
    let mut bytes = fs::read(&copy).expect("read copy");
    let e_lfanew = u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]);
    let tamper_at = 0x50;
    assert!(
        (tamper_at as u32) < e_lfanew,
        "offset must be inside DOS stub"
    );
    bytes[tamper_at] ^= 0x20;
    let tampered = dir.path().join("tampered_copy.dll");
    fs::write(&tampered, &bytes).expect("write tampered copy");

    match WindowsPlatform::new()
        .verify_code_signature(&tampered)
        .expect("verify tampered")
    {
        SignatureTrust::InvalidOrRevoked { reason } => {
            assert!(
                reason.contains("TRUST_E_BAD_DIGEST"),
                "unexpected reason: {reason}"
            );
        }
        other => panic!(
            "tampered copy of {} must be InvalidOrRevoked, got {other:?}",
            source.display()
        ),
    }
}

#[test]
fn signature_check_through_junction_is_blocked() {
    let dir = tempfile::tempdir().expect("tempdir");
    let real = dir.path().join("signed_dir");
    fs::create_dir(&real).expect("mkdir");
    fs::copy(system32().join("kernel32.dll"), real.join("kernel32.dll")).expect("copy");
    let link = dir.path().join("link_dir");
    make_junction(&link, &real);

    assert_os_vendor(&real.join("kernel32.dll"));
    assert!(matches!(
        WindowsPlatform::new().verify_code_signature(&link.join("kernel32.dll")),
        Err(S8Error::ReparsePointBlocked { .. })
    ));
}
