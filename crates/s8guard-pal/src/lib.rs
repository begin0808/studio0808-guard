// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo)
)]

//! Cross-platform security abstraction layer (`PlatformSecurity`) and a
//! standard-library test implementation (`StdTestPlatform`) for Studio0808 Guard.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use s8guard_types::S8Error;

/// Digital code-signature verification verdict returned by the OS platform layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureTrust {
    /// Signed by the operating system vendor (e.g. Microsoft Windows / Apple).
    TrustedOsVendor { subject: String },
    /// Valid third-party Authenticode / OS root-chained code signature.
    TrustedThirdParty { subject: String },
    /// File carries no embedded or catalog code signature.
    Unsigned,
    /// Signature is corrupt, tampered, untrusted, or revoked (high heuristic weight).
    InvalidOrRevoked { reason: String },
}

/// Metadata for a non-default NTFS Alternate Data Stream (ADS) attached to a file (`v1.7.0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlternateDataStream {
    /// Stream name without leading/trailing colons (e.g. `payload.exe` or `Zone.Identifier`).
    pub name: String,
    /// Full Win32 stream path suitable for read-only opening (`C:\path\file.pdf:payload.exe`).
    pub stream_path: PathBuf,
    /// Size of the alternate stream in bytes.
    pub size_bytes: u64,
}

/// Platform-specific security operations required by the scanning, quarantine,
/// and active defense engines.
pub trait PlatformSecurity: Send + Sync {
    /// Checks whether `path` is a symbolic link, directory junction, or mount point
    /// (NTFS Reparse Point / Unix symlink).
    fn is_reparse_or_symlink(&self, path: &Path) -> Result<bool, S8Error>;

    /// Safely opens a file for read-only scanning without following terminal symlinks
    /// and with appropriate share flags to avoid locking user files.
    fn open_safe_readonly(&self, path: &Path) -> Result<File, S8Error>;

    /// Verifies an executable's digital code signature via OS APIs
    /// (WinVerifyTrust on Windows; Security.framework on macOS).
    fn verify_code_signature(&self, path: &Path) -> Result<SignatureTrust, S8Error>;

    /// Atomically verifies that `target_path` contains no reparse points/symlinks,
    /// reads its contents, and safely removes the original file for quarantine.
    fn safe_extract_and_delete(&self, target_path: &Path) -> Result<Vec<u8>, S8Error>;

    /// Safely restores decrypted bytes to `dest_path` only when the parent directory
    /// contains no reparse points/symlinks and `dest_path` does not already exist.
    fn safe_restore_file(&self, dest_path: &Path, plaintext_bytes: &[u8]) -> Result<(), S8Error>;

    /// Suspends a suspicious process (e.g. via `NtSuspendProcess` on Windows).
    fn suspend_process(&self, pid: u32) -> Result<(), S8Error>;

    /// Terminates a confirmed malicious process.
    fn terminate_process(&self, pid: u32) -> Result<(), S8Error>;

    /// Lists non-default Alternate Data Streams (NTFS ADS) attached to `path` (`v1.7.0`).
    ///
    /// Non-Windows platforms and test stubs return an empty list by default.
    fn list_alternate_data_streams(
        &self,
        _path: &Path,
    ) -> Result<Vec<AlternateDataStream>, S8Error> {
        Ok(Vec::new())
    }

    /// Safely reads up to `max_bytes` from a named Alternate Data Stream attached to `path`
    /// after verifying `path` contains no reparse points (`v1.7.0`).
    fn read_alternate_data_stream(
        &self,
        _path: &Path,
        _stream_name: &str,
        _max_bytes: u64,
    ) -> Result<Vec<u8>, S8Error> {
        Ok(Vec::new())
    }
}

/// Pure standard-library implementation of [`PlatformSecurity`] intended for
/// cross-platform unit testing without invoking privileged Win32 APIs.
///
/// Still enforces the anti-symlink red line via `std::fs::symlink_metadata`.
#[derive(Debug, Clone)]
pub struct StdTestPlatform {
    default_signature_trust: SignatureTrust,
}

impl Default for StdTestPlatform {
    fn default() -> Self {
        Self::new()
    }
}

impl StdTestPlatform {
    /// Creates a new `StdTestPlatform` that reports [`SignatureTrust::Unsigned`]
    /// for verified files.
    #[must_use]
    pub fn new() -> Self {
        Self {
            default_signature_trust: SignatureTrust::Unsigned,
        }
    }

    /// Creates a `StdTestPlatform` returning a custom [`SignatureTrust`] result
    /// for unit-testing signer trust branches in downstream crates.
    #[must_use]
    pub fn with_signature_trust(trust: SignatureTrust) -> Self {
        Self {
            default_signature_trust: trust,
        }
    }
}

/// Walks every existing normal path component from root to leaf and rejects any symlink.
fn ensure_no_symlink_in_path(path: &Path) -> Result<(), S8Error> {
    let mut current = PathBuf::new();

    for component in path.components() {
        current.push(component.as_os_str());

        if matches!(component, Component::Normal(_)) {
            match fs::symlink_metadata(&current) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(S8Error::ReparsePointBlocked { path: current });
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => break,
                Err(err) => return Err(S8Error::Io(err)),
            }
        }
    }

    Ok(())
}

impl PlatformSecurity for StdTestPlatform {
    fn is_reparse_or_symlink(&self, path: &Path) -> Result<bool, S8Error> {
        let meta = fs::symlink_metadata(path)?;
        Ok(meta.file_type().is_symlink())
    }

    fn open_safe_readonly(&self, path: &Path) -> Result<File, S8Error> {
        ensure_no_symlink_in_path(path)?;

        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err(S8Error::ReparsePointBlocked {
                path: path.to_path_buf(),
            });
        }

        let file = File::open(path)?;
        Ok(file)
    }

    fn verify_code_signature(&self, path: &Path) -> Result<SignatureTrust, S8Error> {
        ensure_no_symlink_in_path(path)?;

        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err(S8Error::ReparsePointBlocked {
                path: path.to_path_buf(),
            });
        }

        Ok(self.default_signature_trust.clone())
    }

    fn safe_extract_and_delete(&self, target_path: &Path) -> Result<Vec<u8>, S8Error> {
        ensure_no_symlink_in_path(target_path)?;

        let meta = fs::symlink_metadata(target_path)?;
        if meta.file_type().is_symlink() {
            return Err(S8Error::ReparsePointBlocked {
                path: target_path.to_path_buf(),
            });
        }
        if !meta.is_file() {
            return Err(S8Error::Platform(format!(
                "target path is not a regular file: {}",
                target_path.display()
            )));
        }

        let mut bytes = Vec::new();
        {
            let mut file = File::open(target_path)?;
            file.read_to_end(&mut bytes)?;
        }

        fs::remove_file(target_path)?;
        Ok(bytes)
    }

    fn safe_restore_file(&self, dest_path: &Path, plaintext_bytes: &[u8]) -> Result<(), S8Error> {
        let parent = dest_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| {
                S8Error::Platform(format!(
                    "destination path has no valid parent directory: {}",
                    dest_path.display()
                ))
            })?;

        ensure_no_symlink_in_path(parent)?;

        let parent_meta = fs::symlink_metadata(parent)?;
        if parent_meta.file_type().is_symlink() {
            return Err(S8Error::ReparsePointBlocked {
                path: parent.to_path_buf(),
            });
        }
        if !parent_meta.is_dir() {
            return Err(S8Error::Platform(format!(
                "destination parent is not a directory: {}",
                parent.display()
            )));
        }

        match fs::symlink_metadata(dest_path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(S8Error::ReparsePointBlocked {
                    path: dest_path.to_path_buf(),
                });
            }
            Ok(_) => {
                return Err(S8Error::Io(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "destination file already exists",
                )));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(S8Error::Io(err)),
        }

        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dest_path)?;
        file.write_all(plaintext_bytes)?;
        file.sync_all()?;

        Ok(())
    }

    fn suspend_process(&self, pid: u32) -> Result<(), S8Error> {
        if pid == 0 {
            return Err(S8Error::Platform(
                "cannot suspend process with pid 0".to_string(),
            ));
        }
        Ok(())
    }

    fn terminate_process(&self, pid: u32) -> Result<(), S8Error> {
        if pid == 0 {
            return Err(S8Error::Platform(
                "cannot terminate process with pid 0".to_string(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn open_safe_readonly_reads_regular_file() {
        let dir = tempdir().expect("create tempdir");
        let file_path = dir.path().join("clean_sample.txt");
        let payload = b"studio0808 guard pal readonly test";
        fs::write(&file_path, payload).expect("write test file");

        let pal = StdTestPlatform::new();
        assert!(!pal
            .is_reparse_or_symlink(&file_path)
            .expect("check regular file"));

        let mut file = pal
            .open_safe_readonly(&file_path)
            .expect("open regular file readonly");
        let mut read_back = Vec::new();
        file.read_to_end(&mut read_back).expect("read file");
        assert_eq!(read_back, payload);
    }

    #[test]
    fn safe_extract_delete_and_restore_round_trip() {
        let dir = tempdir().expect("create tempdir");
        let file_path = dir.path().join("quarantine_target.bin");
        let payload = b"synthetic-non-malicious-payload-bytes";
        fs::write(&file_path, payload).expect("write target file");

        let pal = StdTestPlatform::new();

        // Extract and delete original.
        let extracted = pal
            .safe_extract_and_delete(&file_path)
            .expect("extract and delete");
        assert_eq!(extracted, payload);
        assert!(!file_path.exists());

        // Restore to original path.
        pal.safe_restore_file(&file_path, &extracted)
            .expect("restore file");
        assert!(file_path.exists());
        assert_eq!(fs::read(&file_path).expect("read restored"), payload);
    }

    #[test]
    fn safe_restore_refuses_to_overwrite_existing_file() {
        let dir = tempdir().expect("create tempdir");
        let existing_path = dir.path().join("existing.dat");
        fs::write(&existing_path, b"original").expect("write existing file");

        let pal = StdTestPlatform::new();
        let err = pal
            .safe_restore_file(&existing_path, b"overwrite-attempt")
            .expect_err("must not overwrite existing file");

        assert!(matches!(
            err,
            S8Error::Io(ref io_err) if io_err.kind() == io::ErrorKind::AlreadyExists
        ));
        assert_eq!(
            fs::read(&existing_path).expect("read original"),
            b"original"
        );
    }

    #[test]
    fn verify_code_signature_respects_configured_trust() {
        let dir = tempdir().expect("create tempdir");
        let file_path = dir.path().join("dummy.exe");
        fs::write(&file_path, b"MZ").expect("write dummy file");

        let default_pal = StdTestPlatform::new();
        assert_eq!(
            default_pal
                .verify_code_signature(&file_path)
                .expect("verify unsigned"),
            SignatureTrust::Unsigned
        );

        let trusted_pal = StdTestPlatform::with_signature_trust(SignatureTrust::TrustedOsVendor {
            subject: "Microsoft Windows".to_string(),
        });
        assert_eq!(
            trusted_pal
                .verify_code_signature(&file_path)
                .expect("verify trusted"),
            SignatureTrust::TrustedOsVendor {
                subject: "Microsoft Windows".to_string()
            }
        );
    }

    #[test]
    fn process_controls_validate_pid() {
        let pal = StdTestPlatform::new();
        assert!(matches!(pal.suspend_process(0), Err(S8Error::Platform(_))));
        assert!(matches!(
            pal.terminate_process(0),
            Err(S8Error::Platform(_))
        ));
        assert!(pal.suspend_process(1234).is_ok());
        assert!(pal.terminate_process(1234).is_ok());
    }

    #[test]
    fn symlink_operations_are_blocked_when_os_allows_symlink_creation() {
        let dir = tempdir().expect("create tempdir");
        let target = dir.path().join("real.txt");
        let link = dir.path().join("link.txt");
        fs::write(&target, b"real data").expect("write target");

        #[cfg(windows)]
        let link_result = std::os::windows::fs::symlink_file(&target, &link);
        #[cfg(unix)]
        let link_result = std::os::unix::fs::symlink(&target, &link);

        // On Windows without Developer Mode or SeCreateSymbolicLinkPrivilege,
        // creating a symlink returns PermissionDenied (OS error 1314).
        if link_result.is_err() {
            return;
        }

        let pal = StdTestPlatform::new();
        assert!(pal.is_reparse_or_symlink(&link).expect("detect symlink"));
        assert!(matches!(
            pal.open_safe_readonly(&link),
            Err(S8Error::ReparsePointBlocked { .. })
        ));
        assert!(matches!(
            pal.safe_extract_and_delete(&link),
            Err(S8Error::ReparsePointBlocked { .. })
        ));
        assert!(matches!(
            pal.safe_restore_file(&link, b"new"),
            Err(S8Error::ReparsePointBlocked { .. })
        ));
    }
}
