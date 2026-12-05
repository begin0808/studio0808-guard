// SPDX-License-Identifier: MPL-2.0

//! Windows integration tests for SDDL / DACL hardened Named Pipes and
//! anti-reparse-point restricted directory ACLs (`FC-07` security primitives).

#![cfg(windows)]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;
use std::process::Command;

use s8guard_pal_win::{
    create_secure_named_pipe_handle, named_pipe_client_pid, protect_restricted_directory,
    query_object_dacl_sddl, DirectoryAclScope,
};
use s8guard_types::S8Error;
use tempfile::tempdir;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, READ_CONTROL,
};

fn make_junction(link: &Path, target: &Path) {
    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .status()
        .expect("invoke cmd mklink /J");
    assert!(status.success(), "mklink /J failed");
}

#[test]
fn secure_named_pipe_enforces_protected_dacl_and_first_instance() {
    let pipe_name = format!(r"\\.\pipe\s8guard-pal-test-{}", std::process::id());
    let pipe = create_secure_named_pipe_handle(&pipe_name, true)
        .expect("create first hardened named pipe instance");

    // Verify the live kernel object DACL matches our hardened SDDL policy.
    let sddl = query_object_dacl_sddl(&pipe, false).expect("query pipe DACL SDDL");
    assert!(
        sddl.starts_with("D:P"),
        "pipe DACL must be protected: {sddl}"
    );
    assert!(
        sddl.contains("(D;;GA;;;NU)") || sddl.contains("(D;;FA;;;NU)"),
        "pipe DACL must deny NETWORK (NU): {sddl}"
    );
    assert!(
        sddl.contains("(D;;GA;;;AN)") || sddl.contains("(D;;FA;;;AN)"),
        "pipe DACL must deny ANONYMOUS (AN): {sddl}"
    );
    assert!(sddl.contains("SY)"), "pipe DACL must allow SYSTEM: {sddl}");
    assert!(
        sddl.contains("BA)"),
        "pipe DACL must allow Administrators: {sddl}"
    );
    assert!(
        !sddl.contains("WD)"),
        "pipe DACL must NOT grant access to Everyone (WD): {sddl}"
    );

    // Attempting to squat with `first_pipe_instance = true` while the first
    // server is alive MUST be rejected by Windows.
    let squat = create_secure_named_pipe_handle(&pipe_name, true);
    assert!(
        squat.is_err(),
        "second pipe creation with first_instance=true must fail"
    );

    // Non-first instance by the same server succeeds.
    let second = create_secure_named_pipe_handle(&pipe_name, false)
        .expect("second pipe instance with first_instance=false should succeed");
    drop(second);
    drop(pipe);
}

#[test]
fn restricted_directory_dacl_strips_broad_principals_and_blocks_junctions() {
    let tmp = tempdir().expect("tempdir");
    let vault_dir = tmp.path().join("quarantine");
    fs::create_dir(&vault_dir).expect("create vault dir");

    let scope = protect_restricted_directory(&vault_dir).expect("apply restricted DACL");
    assert!(matches!(
        scope,
        DirectoryAclScope::SystemAndAdminsOnly | DirectoryAclScope::SystemAdminsAndCurrentUser
    ));

    // Read back the live NTFS directory DACL and confirm it is protected and
    // does not grant access to Everyone (WD), Users (BU), or Authenticated Users (AU).
    let dir_handle = OpenOptions::new()
        .read(false)
        .access_mode(READ_CONTROL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&vault_dir)
        .expect("open directory for READ_CONTROL");
    let sddl = query_object_dacl_sddl(&dir_handle, true).expect("query dir DACL SDDL");
    assert!(
        sddl.starts_with("D:P"),
        "dir DACL must be protected: {sddl}"
    );
    assert!(sddl.contains("SY)"), "dir DACL must include SYSTEM: {sddl}");
    assert!(
        sddl.contains("BA)"),
        "dir DACL must include Administrators: {sddl}"
    );
    assert!(
        !sddl.contains("WD)") && !sddl.contains("BU)") && !sddl.contains("AU)"),
        "dir DACL must strip Everyone/Users/Authenticated Users: {sddl}"
    );

    // Owner/daemon can still create and read files inside the hardened folder.
    let probe = vault_dir.join("probe.tmp");
    let mut f = fs::File::create(&probe).expect("create file in hardened dir");
    f.write_all(b"ok").expect("write probe");
    drop(f);
    assert_eq!(fs::read(&probe).expect("read probe"), b"ok");

    // Anti-LPE Red Line 2: attempting to apply DACL through an NTFS Directory
    // Junction MUST be rejected with `ReparsePointBlocked`.
    let real_target = tmp.path().join("victim");
    fs::create_dir(&real_target).expect("create victim");
    let junction = tmp.path().join("evil-junction");
    make_junction(&junction, &real_target);

    let err = protect_restricted_directory(&junction)
        .expect_err("junction target must be rejected before SetSecurityInfo");
    assert!(
        matches!(err, S8Error::ReparsePointBlocked { .. }),
        "expected ReparsePointBlocked, got {err:?}"
    );

    // Also test a child directory nested *under* a junction (ancestor reparse check).
    let nested_real = real_target.join("sub");
    fs::create_dir(&nested_real).expect("create nested");
    let err_nested = protect_restricted_directory(&junction.join("sub"))
        .expect_err("ancestor junction must be rejected");
    assert!(
        matches!(err_nested, S8Error::ReparsePointBlocked { .. }),
        "expected ReparsePointBlocked, got {err_nested:?}"
    );

    // Verify `named_pipe_client_pid` rejects an unconnected pipe cleanly (no panic).
    let pipe_name = format!(r"\\.\pipe\s8guard-pal-pid-{}", std::process::id());
    let pipe = create_secure_named_pipe_handle(&pipe_name, true).expect("pipe");
    assert!(named_pipe_client_pid(&pipe).is_err());
}
