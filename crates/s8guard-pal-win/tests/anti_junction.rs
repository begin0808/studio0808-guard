// SPDX-License-Identifier: MPL-2.0

//! Red line 2: NTFS junction / symlink anti-LPE attack simulations.
//!
//! Every test plants a reparse point in an "attacker" directory that points at
//! a "protected" directory and asserts that the privileged operation is
//! refused with `S8Error::ReparsePointBlocked` while the protected files stay
//! byte-for-byte intact.

#![cfg(windows)]

mod common;

use std::fs;
use std::path::Path;

use common::{make_junction, JunctionFixture, PROTECTED_CONTENT};
use s8guard_pal::PlatformSecurity;
use s8guard_pal_win::WindowsPlatform;
use s8guard_types::S8Error;

fn assert_blocked<T: std::fmt::Debug>(result: Result<T, S8Error>, what: &str) {
    match result {
        Err(S8Error::ReparsePointBlocked { .. }) => {}
        other => panic!("{what}: expected ReparsePointBlocked, got {other:?}"),
    }
}

#[test]
fn junction_is_detected_as_reparse_point() {
    let fx = JunctionFixture::new();
    let pal = WindowsPlatform::new();

    assert!(pal
        .is_reparse_or_symlink(&fx.junction)
        .expect("query junction"));
    assert!(!pal
        .is_reparse_or_symlink(&fx.protected)
        .expect("query real dir"));
    assert!(!pal.is_reparse_or_symlink(&fx.victim).expect("query file"));
    assert!(!pal
        .is_reparse_or_symlink(&fx.attacker)
        .expect("query attacker dir"));
}

#[test]
fn is_reparse_on_missing_path_is_an_error_not_a_panic() {
    let fx = JunctionFixture::new();
    let pal = WindowsPlatform::new();
    let missing = fx.root.path().join("does_not_exist.bin");
    assert!(matches!(
        pal.is_reparse_or_symlink(&missing),
        Err(S8Error::Io(ref e)) if e.kind() == std::io::ErrorKind::NotFound
    ));
}

#[test]
fn extract_through_junction_is_blocked_and_target_survives() {
    let fx = JunctionFixture::new();
    let pal = WindowsPlatform::new();

    assert_blocked(
        pal.safe_extract_and_delete(&fx.junction.join("kernel_like.dll")),
        "extract via junction",
    );
    fx.assert_victims_intact();
}

#[test]
fn extract_of_junction_itself_is_blocked() {
    let fx = JunctionFixture::new();
    let pal = WindowsPlatform::new();

    assert_blocked(
        pal.safe_extract_and_delete(&fx.junction),
        "extract junction itself",
    );
    assert!(pal
        .is_reparse_or_symlink(&fx.junction)
        .expect("junction still present"));
    fx.assert_victims_intact();
}

#[test]
fn restore_through_junction_is_blocked_and_nothing_is_written() {
    let fx = JunctionFixture::new();
    let pal = WindowsPlatform::new();

    assert_blocked(
        pal.safe_restore_file(&fx.junction.join("planted.dll"), b"evil"),
        "restore new file via junction",
    );
    assert!(!fx.protected.join("planted.dll").exists());

    // An existing file behind the junction must be reported as blocked, not
    // merely "already exists" (which would leak information and be fragile).
    assert_blocked(
        pal.safe_restore_file(&fx.junction.join("kernel_like.dll"), b"evil"),
        "restore over existing file via junction",
    );
    fx.assert_victims_intact();
}

#[test]
fn restore_onto_junction_path_is_blocked() {
    let fx = JunctionFixture::new();
    let pal = WindowsPlatform::new();

    assert_blocked(
        pal.safe_restore_file(&fx.junction, b"evil"),
        "restore onto junction name",
    );
    assert!(pal
        .is_reparse_or_symlink(&fx.junction)
        .expect("junction still present"));
    fx.assert_victims_intact();
}

#[test]
fn nested_ancestor_junction_is_blocked() {
    let fx = JunctionFixture::new();
    let pal = WindowsPlatform::new();
    let via_junction = fx.junction.join("sub");

    assert_blocked(
        pal.safe_extract_and_delete(&via_junction.join("nested.bin")),
        "extract nested via junction",
    );
    assert_blocked(
        pal.safe_restore_file(&via_junction.join("new.bin"), b"evil"),
        "restore nested via junction",
    );
    assert!(!fx.protected.join("sub").join("new.bin").exists());
    fx.assert_victims_intact();
}

#[test]
fn readonly_open_through_ancestor_junction_is_caught_by_final_path_check() {
    // `open_safe_readonly` performs no ancestor walk (hot scan path); the
    // junction in the middle of the path is detected purely through
    // GetFinalPathNameByHandleW on the opened handle.
    let fx = JunctionFixture::new();
    let pal = WindowsPlatform::new();
    let through = fx.junction.join("kernel_like.dll");

    assert_blocked(pal.open_safe_readonly(&through), "readonly via junction");
    assert_blocked(
        pal.verify_code_signature(&through),
        "verify signature via junction",
    );
    fx.assert_victims_intact();
}

#[test]
fn readonly_open_of_junction_itself_is_blocked() {
    let fx = JunctionFixture::new();
    let pal = WindowsPlatform::new();
    assert_blocked(pal.open_safe_readonly(&fx.junction), "readonly junction");
    assert_blocked(
        pal.verify_code_signature(&fx.junction),
        "verify junction itself",
    );
}

#[test]
fn junction_swapped_in_after_scan_is_caught_at_quarantine_time() {
    // TOCTOU model: the scanner saw a legitimate directory, then the attacker
    // replaced it with a junction to the protected directory before the
    // privileged quarantine step ran against the previously scanned path.
    let fx = JunctionFixture::new();
    let pal = WindowsPlatform::new();

    let staging = fx.attacker.join("staging");
    fs::create_dir(&staging).expect("create staging");
    let scanned_path = staging.join("kernel_like.dll");
    fs::write(&scanned_path, b"benign-looking-at-scan-time").expect("write staged");
    assert!(!pal
        .is_reparse_or_symlink(&staging)
        .expect("staging is real"));
    let mut handle = pal
        .open_safe_readonly(&scanned_path)
        .expect("scan-time open succeeds");
    let mut buf = Vec::new();
    std::io::Read::read_to_end(&mut handle, &mut buf).expect("scan read");
    drop(handle);

    // Attacker swap.
    fs::remove_file(&scanned_path).expect("remove staged file");
    fs::remove_dir(&staging).expect("remove staging dir");
    make_junction(&staging, &fx.protected);

    assert_blocked(
        pal.safe_extract_and_delete(&scanned_path),
        "quarantine after swap",
    );
    assert_blocked(
        pal.safe_restore_file(&staging.join("restored.dll"), b"x"),
        "restore after swap",
    );
    fx.assert_victims_intact();
}

fn try_symlink_file(target: &Path, link: &Path) -> bool {
    match std::os::windows::fs::symlink_file(target, link) {
        Ok(()) => true,
        Err(err) => {
            // ERROR_PRIVILEGE_NOT_HELD (1314): no Developer Mode / privilege.
            eprintln!("skipping symlink assertions: cannot create symlink ({err})");
            false
        }
    }
}

#[test]
fn file_symlinks_are_blocked_when_creatable() {
    let fx = JunctionFixture::new();
    let pal = WindowsPlatform::new();
    let link = fx.attacker.join("victim_link.dll");
    if !try_symlink_file(&fx.victim, &link) {
        return;
    }

    assert!(pal.is_reparse_or_symlink(&link).expect("detect symlink"));
    assert_blocked(pal.open_safe_readonly(&link), "readonly symlink");
    assert_blocked(pal.verify_code_signature(&link), "verify symlink");
    assert_blocked(pal.safe_extract_and_delete(&link), "extract symlink");
    assert_blocked(pal.safe_restore_file(&link, b"evil"), "restore symlink");
    assert!(pal
        .is_reparse_or_symlink(&link)
        .expect("symlink still there"));
    fx.assert_victims_intact();
}

#[test]
fn dangling_file_symlink_is_not_written_through_when_creatable() {
    let fx = JunctionFixture::new();
    let pal = WindowsPlatform::new();
    let would_be_created = fx.protected.join("dropped.dll");
    let link = fx.attacker.join("dangling.dll");
    if !try_symlink_file(&would_be_created, &link) {
        return;
    }

    assert_blocked(
        pal.safe_restore_file(&link, PROTECTED_CONTENT),
        "restore via dangling symlink",
    );
    assert!(!would_be_created.exists());
}
