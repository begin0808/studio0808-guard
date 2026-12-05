// SPDX-License-Identifier: MPL-2.0

//! Shared helpers for the `s8guard-pal-win` integration tests.
//!
//! Junctions are created with `cmd /c mklink /J`, which needs no administrator
//! rights or Developer Mode. Junction targets are always temporary
//! directories, never real system folders, so a failed test can never leave a
//! link into `C:\Windows` behind.

#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use tempfile::TempDir;

/// Creates an NTFS directory junction `link` -> `target`.
pub fn make_junction(link: &Path, target: &Path) {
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

/// Content of the simulated protected system file.
pub const PROTECTED_CONTENT: &[u8] = b"STUDIO0808-SIMULATED-SYSTEM32-FILE-DO-NOT-TOUCH";

/// Layout simulating a low-privilege attacker who plants a junction inside a
/// user-writable folder pointing at a "protected" (System32-like) directory.
///
/// ```text
/// <tmp>/protected_system32/kernel_like.dll     (victim file)
/// <tmp>/protected_system32/sub/nested.bin      (victim file, nested)
/// <tmp>/attacker/evil_link  ==junction==>  <tmp>/protected_system32
/// ```
pub struct JunctionFixture {
    pub root: TempDir,
    pub protected: PathBuf,
    pub victim: PathBuf,
    pub nested_victim: PathBuf,
    pub attacker: PathBuf,
    pub junction: PathBuf,
}

impl JunctionFixture {
    pub fn new() -> Self {
        let root = tempfile::tempdir().expect("create tempdir");
        let protected = root.path().join("protected_system32");
        fs::create_dir_all(protected.join("sub")).expect("create protected dir");
        let victim = protected.join("kernel_like.dll");
        fs::write(&victim, PROTECTED_CONTENT).expect("write victim");
        let nested_victim = protected.join("sub").join("nested.bin");
        fs::write(&nested_victim, PROTECTED_CONTENT).expect("write nested victim");

        let attacker = root.path().join("attacker");
        fs::create_dir_all(&attacker).expect("create attacker dir");
        let junction = attacker.join("evil_link");
        make_junction(&junction, &protected);

        Self {
            root,
            protected,
            victim,
            nested_victim,
            attacker,
            junction,
        }
    }

    /// Asserts that the protected victim files are still present and untouched.
    pub fn assert_victims_intact(&self) {
        assert_eq!(
            fs::read(&self.victim).expect("victim must still exist"),
            PROTECTED_CONTENT
        );
        assert_eq!(
            fs::read(&self.nested_victim).expect("nested victim must still exist"),
            PROTECTED_CONTENT
        );
    }
}
