// SPDX-License-Identifier: MPL-2.0

//! Functional and boundary tests for the safe file primitives: share-friendly
//! read-only opens, locked-file tolerance (red line 3), handle-based
//! quarantine extraction, and create-new-only restore.

#![cfg(windows)]

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use s8guard_pal::PlatformSecurity;
use s8guard_pal_win::{is_locked_error, WindowsPlatform};
use s8guard_types::S8Error;

const PAYLOAD: &[u8] = b"synthetic-non-malicious-quarantine-payload";

#[test]
fn open_safe_readonly_reads_regular_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("clean.txt");
    fs::write(&path, PAYLOAD).expect("write");

    let pal = WindowsPlatform::new();
    let mut file = pal.open_safe_readonly(&path).expect("open readonly");
    let mut back = Vec::new();
    file.read_to_end(&mut back).expect("read");
    assert_eq!(back, PAYLOAD);

    // The handle is read-only.
    assert!(file.write_all(b"x").is_err());
}

#[test]
fn open_safe_readonly_does_not_lock_user_files() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("being_edited.txt");
    fs::write(&path, PAYLOAD).expect("write");

    let pal = WindowsPlatform::new();
    let _scan_handle = pal.open_safe_readonly(&path).expect("open readonly");

    // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE: the user's
    // editor / compiler can keep writing, renaming and deleting.
    let mut writer = OpenOptions::new()
        .write(true)
        .open(&path)
        .expect("concurrent writer must not be blocked by the scanner");
    writer.write_all(b"edited").expect("concurrent write");
    drop(writer);

    let renamed = dir.path().join("renamed.txt");
    fs::rename(&path, &renamed).expect("concurrent rename must not be blocked");
    fs::remove_file(&renamed).expect("concurrent delete must not be blocked");
}

#[test]
fn open_safe_readonly_rejects_directories_and_missing_files() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pal = WindowsPlatform::new();

    assert!(pal.open_safe_readonly(dir.path()).is_err());
    assert!(matches!(
        pal.open_safe_readonly(&dir.path().join("missing.bin")),
        Err(S8Error::Io(ref e)) if e.kind() == io::ErrorKind::NotFound
    ));
    assert!(pal.open_safe_readonly(Path::new("")).is_err());
}

fn lock_exclusively(path: &Path) -> fs::File {
    OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(path)
        .expect("open with exclusive share mode")
}

#[test]
fn locked_file_yields_lock_error_for_readonly_open() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("pagefile_like.sys");
    fs::write(&path, PAYLOAD).expect("write");

    let _lock = lock_exclusively(&path);
    let pal = WindowsPlatform::new();

    let err = pal
        .open_safe_readonly(&path)
        .expect_err("exclusive lock must be reported");
    assert!(is_locked_error(&err), "unexpected error: {err:?}");

    let err = pal
        .verify_code_signature(&path)
        .expect_err("exclusive lock must be reported");
    assert!(is_locked_error(&err), "unexpected error: {err:?}");
}

#[test]
fn locked_file_yields_lock_error_for_extraction_and_survives() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("hive_like.dat");
    fs::write(&path, PAYLOAD).expect("write");

    let pal = WindowsPlatform::new();
    {
        let _lock = lock_exclusively(&path);
        let err = pal
            .safe_extract_and_delete(&path)
            .expect_err("locked file cannot be quarantined");
        assert!(is_locked_error(&err), "unexpected error: {err:?}");
    }
    assert_eq!(fs::read(&path).expect("file survives"), PAYLOAD);
}

#[test]
fn extract_and_restore_round_trip() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("quarantine_target.bin");
    fs::write(&path, PAYLOAD).expect("write");

    let pal = WindowsPlatform::new();
    let bytes = pal.safe_extract_and_delete(&path).expect("extract");
    assert_eq!(bytes, PAYLOAD);
    assert!(!path.exists(), "original must be deleted");

    pal.safe_restore_file(&path, &bytes).expect("restore");
    assert_eq!(fs::read(&path).expect("read restored"), PAYLOAD);
}

#[test]
fn extract_and_restore_unicode_and_empty_files() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pal = WindowsPlatform::new();

    let unicode = dir.path().join("測試檔案 – ünïcödé.bin");
    fs::write(&unicode, PAYLOAD).expect("write unicode");
    let bytes = pal
        .safe_extract_and_delete(&unicode)
        .expect("extract unicode");
    assert_eq!(bytes, PAYLOAD);
    assert!(!unicode.exists());
    pal.safe_restore_file(&unicode, &bytes)
        .expect("restore unicode");
    assert_eq!(fs::read(&unicode).expect("read"), PAYLOAD);

    let empty = dir.path().join("empty.bin");
    fs::write(&empty, b"").expect("write empty");
    assert!(pal
        .safe_extract_and_delete(&empty)
        .expect("extract empty")
        .is_empty());
    assert!(!empty.exists());
    pal.safe_restore_file(&empty, b"").expect("restore empty");
    assert_eq!(fs::metadata(&empty).expect("meta").len(), 0);
}

#[test]
fn extract_and_restore_paths_longer_than_max_path() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut deep = dir.path().to_path_buf();
    while deep.as_os_str().len() < 300 {
        deep.push("a_fairly_long_directory_name_segment");
    }
    fs::create_dir_all(&deep).expect("create deep dirs");
    let path = deep.join("deep_file.bin");
    fs::write(&path, PAYLOAD).expect("write deep file");
    assert!(path.as_os_str().len() > 260);

    let pal = WindowsPlatform::new();
    let mut file = pal.open_safe_readonly(&path).expect("open long path");
    let mut back = Vec::new();
    file.read_to_end(&mut back).expect("read long path");
    drop(file);
    assert_eq!(back, PAYLOAD);

    let bytes = pal
        .safe_extract_and_delete(&path)
        .expect("extract long path");
    assert!(!path.exists());
    pal.safe_restore_file(&path, &bytes)
        .expect("restore long path");
    assert_eq!(fs::read(&path).expect("read"), PAYLOAD);
}

#[test]
fn extract_ignores_readonly_attribute() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("readonly.bin");
    fs::write(&path, PAYLOAD).expect("write");
    let mut perms = fs::metadata(&path).expect("meta").permissions();
    perms.set_readonly(true);
    fs::set_permissions(&path, perms).expect("set readonly");

    let pal = WindowsPlatform::new();
    let bytes = pal
        .safe_extract_and_delete(&path)
        .expect("readonly malware must still be quarantinable");
    assert_eq!(bytes, PAYLOAD);
    assert!(!path.exists());
}

#[test]
fn extract_refuses_hard_linked_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let original = dir.path().join("original.bin");
    let alias = dir.path().join("alias.bin");
    fs::write(&original, PAYLOAD).expect("write");
    fs::hard_link(&original, &alias).expect("create hard link");

    let pal = WindowsPlatform::new();
    assert!(matches!(
        pal.safe_extract_and_delete(&alias),
        Err(S8Error::Platform(_))
    ));
    assert_eq!(fs::read(&original).expect("original intact"), PAYLOAD);
    assert_eq!(fs::read(&alias).expect("alias intact"), PAYLOAD);
}

#[test]
fn extract_rejects_directories() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sub = dir.path().join("subdir");
    fs::create_dir(&sub).expect("mkdir");

    let pal = WindowsPlatform::new();
    assert!(pal.safe_extract_and_delete(&sub).is_err());
    assert!(sub.is_dir());
}

#[test]
fn restore_refuses_to_overwrite_existing_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("existing.dat");
    fs::write(&path, b"original").expect("write");

    let pal = WindowsPlatform::new();
    let err = pal
        .safe_restore_file(&path, b"overwrite-attempt")
        .expect_err("must not overwrite");
    assert!(matches!(
        err,
        S8Error::Io(ref e) if e.kind() == io::ErrorKind::AlreadyExists
    ));
    assert_eq!(fs::read(&path).expect("read"), b"original");
}

#[test]
fn restore_requires_existing_parent_directory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing_parent = dir.path().join("no_such_dir");
    let dest = missing_parent.join("file.bin");

    let pal = WindowsPlatform::new();
    assert!(pal.safe_restore_file(&dest, PAYLOAD).is_err());
    assert!(
        !missing_parent.exists(),
        "restore must not create directories"
    );
}

/// Returns the 8.3 short form of `path` via cmd's `%~sI` expansion.
fn short_path(path: &Path) -> Option<PathBuf> {
    let output = Command::new("cmd")
        .raw_arg(format!(
            "/C for %I in (\"{}\") do @echo %~sI",
            path.display()
        ))
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    (!text.is_empty()).then(|| PathBuf::from(text))
}

#[test]
fn short_8dot3_paths_are_not_false_positives() {
    let dir = tempfile::tempdir().expect("tempdir");
    let long_dir = dir.path().join("VeryLongDirectoryNameForShortAlias");
    fs::create_dir(&long_dir).expect("mkdir");
    let path = long_dir.join("LongFileNameForShortAliasTest.bin");
    fs::write(&path, PAYLOAD).expect("write");

    let Some(short) = short_path(&path) else {
        eprintln!("skipping: could not compute 8.3 path");
        return;
    };
    if short == path {
        eprintln!("note: 8.3 name generation disabled on this volume");
    }

    let pal = WindowsPlatform::new();
    let mut file = pal
        .open_safe_readonly(&short)
        .expect("short path must be accepted");
    let mut back = Vec::new();
    file.read_to_end(&mut back).expect("read");
    drop(file);
    assert_eq!(back, PAYLOAD);

    let bytes = pal
        .safe_extract_and_delete(&short)
        .expect("extract via short path");
    assert!(!path.exists());

    let short_dir = short.parent().expect("parent").to_path_buf();
    pal.safe_restore_file(&short_dir.join("restored.bin"), &bytes)
        .expect("restore into short-named directory");
    assert_eq!(
        fs::read(long_dir.join("restored.bin")).expect("read"),
        PAYLOAD
    );
}
