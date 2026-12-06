// SPDX-License-Identifier: MPL-2.0

//! [`WindowsPlatform`]: the Windows 10/11 [`PlatformSecurity`] implementation.

use std::fs::File;
use std::path::Path;

use s8guard_pal::{AlternateDataStream, PlatformSecurity, SignatureTrust};
use s8guard_types::S8Error;
use windows_sys::Win32::Foundation::{ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION};

use crate::win_util::{absolute_path, WidePath};
use crate::{authenticode, fs_guard, process};

/// Windows implementation of the Studio0808 Guard platform security layer.
///
/// Stateless and cheap to construct; safe to share across scanner threads.
#[derive(Debug, Clone, Copy, Default)]
pub struct WindowsPlatform;

impl WindowsPlatform {
    /// Creates a new Windows platform layer.
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    /// Resumes a process frozen by [`PlatformSecurity::suspend_process`]
    /// (false-positive recovery). Protected PIDs are refused.
    ///
    /// # Errors
    /// Returns [`S8Error::Platform`] if the PID is protected, cannot be
    /// opened, or `NtResumeProcess` fails.
    pub fn resume_process(&self, pid: u32) -> Result<(), S8Error> {
        process::resume_process(pid)
    }

    /// [`PlatformSecurity::suspend_process`] with an additional identity pin:
    /// when `expected_creation_time` is `Some`, the process is frozen only if
    /// its creation time (FILETIME ticks, as reported by Restart Manager)
    /// still matches, so a recycled PID is never frozen.
    ///
    /// All other rails apply unchanged: PID 0/4/self, `IsProcessCritical`
    /// and the hard [`crate::PROTECTED_PROCESS_NAMES`] list, all checked on
    /// the same handle that is suspended.
    ///
    /// # Errors
    /// [`S8Error::Platform`] if any rail refuses or `NtSuspendProcess` fails.
    pub fn suspend_process_verified(
        &self,
        pid: u32,
        expected_creation_time: Option<u64>,
    ) -> Result<(), S8Error> {
        process::suspend_process_verified(pid, expected_creation_time)
    }

    /// [`PlatformSecurity::terminate_process`] with the same identity pin as
    /// [`Self::suspend_process_verified`].
    ///
    /// # Errors
    /// [`S8Error::Platform`] if any rail refuses or `TerminateProcess` fails.
    pub fn terminate_process_verified(
        &self,
        pid: u32,
        expected_creation_time: Option<u64>,
    ) -> Result<(), S8Error> {
        process::terminate_process_verified(pid, expected_creation_time)
    }

    /// Marks an existing regular file hidden through a no-follow,
    /// final-path-verified handle (canary decoys).
    ///
    /// # Errors
    /// [`S8Error::ReparsePointBlocked`] for any reparse point in the path,
    /// otherwise [`S8Error::Io`] / [`S8Error::Platform`].
    pub fn set_hidden_attribute(&self, path: &Path) -> Result<(), S8Error> {
        fs_guard::set_hidden_attribute(path)
    }

    /// Returns `true` while another process still has `path` open for
    /// writing (hot-folder write-completion probe).
    ///
    /// # Errors
    /// Any open failure other than a sharing/lock violation.
    pub fn is_file_write_locked(&self, path: &Path) -> Result<bool, S8Error> {
        fs_guard::is_file_write_locked(path)
    }

    /// Resolves the real location of an existing path (for comparisons only).
    ///
    /// # Errors
    /// [`S8Error::Io`] if the path cannot be opened.
    pub fn resolve_final_path(&self, path: &Path) -> Result<std::path::PathBuf, S8Error> {
        fs_guard::resolve_final_path(path)
    }
}

/// Returns `true` if `err` is a Windows sharing or lock violation
/// (`ERROR_SHARING_VIOLATION` / `ERROR_LOCK_VIOLATION`), i.e. the file is
/// held exclusively by another process (`pagefile.sys`, registry hives, ...).
///
/// The scan pipeline maps these to `ScanVerdict::SkippedLocked` instead of
/// treating them as fatal or retrying.
#[must_use]
pub fn is_locked_error(err: &S8Error) -> bool {
    match err {
        S8Error::FileLocked { .. } => true,
        S8Error::Io(io_err) => matches!(
            io_err.raw_os_error().and_then(|c| u32::try_from(c).ok()),
            Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
        ),
        _ => false,
    }
}

impl PlatformSecurity for WindowsPlatform {
    fn is_reparse_or_symlink(&self, path: &Path) -> Result<bool, S8Error> {
        fs_guard::is_reparse_or_symlink(path)
    }

    fn open_safe_readonly(&self, path: &Path) -> Result<File, S8Error> {
        fs_guard::open_safe_readonly(path)
    }

    fn verify_code_signature(&self, path: &Path) -> Result<SignatureTrust, S8Error> {
        // Verify through the same no-follow, final-path-checked handle so the
        // file cannot be swapped between the reparse check and WinVerifyTrust.
        let file = fs_guard::open_safe_readonly(path)?;
        let wide = WidePath::verbatim(&absolute_path(path)?)?;
        authenticode::verify_file_signature(&file, &wide)
    }

    fn safe_extract_and_delete(&self, target_path: &Path) -> Result<Vec<u8>, S8Error> {
        fs_guard::safe_extract_and_delete(target_path)
    }

    fn safe_restore_file(&self, dest_path: &Path, plaintext_bytes: &[u8]) -> Result<(), S8Error> {
        fs_guard::safe_restore_file(dest_path, plaintext_bytes)
    }

    fn suspend_process(&self, pid: u32) -> Result<(), S8Error> {
        process::suspend_process(pid)
    }

    fn terminate_process(&self, pid: u32) -> Result<(), S8Error> {
        process::terminate_process(pid)
    }

    fn list_alternate_data_streams(
        &self,
        path: &Path,
    ) -> Result<Vec<AlternateDataStream>, S8Error> {
        fs_guard::list_alternate_data_streams(path)
    }

    fn read_alternate_data_stream(
        &self,
        path: &Path,
        stream_name: &str,
        max_bytes: u64,
    ) -> Result<Vec<u8>, S8Error> {
        fs_guard::read_alternate_data_stream(path, stream_name, max_bytes)
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;

    #[test]
    fn lock_errors_are_classified() {
        let sharing = S8Error::Io(io::Error::from_raw_os_error(32));
        let lock = S8Error::Io(io::Error::from_raw_os_error(33));
        let denied = S8Error::Io(io::Error::from_raw_os_error(5));
        assert!(is_locked_error(&sharing));
        assert!(is_locked_error(&lock));
        assert!(!is_locked_error(&denied));
        assert!(!is_locked_error(&S8Error::Platform("x".into())));
    }

    #[test]
    fn windows_platform_is_send_sync_trait_object() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<WindowsPlatform>();
        let _boxed: Box<dyn PlatformSecurity> = Box::new(WindowsPlatform::new());
    }
}
