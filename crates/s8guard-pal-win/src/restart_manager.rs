// SPDX-License-Identifier: MPL-2.0

//! "Who is holding this file?" via the Windows Restart Manager
//! (`rstrtmgr.dll`: `RmStartSession` / `RmRegisterResources` / `RmGetList`).
//!
//! Used by the FC-09 canary shield to attribute a tampered decoy file to the
//! process that currently has it open. Restart Manager is a documented,
//! user-mode API (no kernel driver, A1), works without administrator rights
//! for processes in the caller's own security context, and reports the
//! process start time so callers can detect PID reuse before acting.
//!
//! Every session is owned by an RAII guard that calls `RmEndSession` on all
//! exit paths (Restart Manager sessions are a limited system-wide resource).

use std::path::{Path, PathBuf};
use std::ptr;

use s8guard_types::S8Error;
use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS, FILETIME};
use windows_sys::Win32::System::RestartManager::{
    RmEndSession, RmGetList, RmRegisterResources, RmStartSession, CCH_RM_SESSION_KEY,
    RM_PROCESS_INFO,
};

use crate::win_util::{absolute_path, WidePath};

/// Maximum number of files registered in one query (bounded work per alert).
pub const MAX_RM_RESOURCES: usize = 256;

/// Maximum number of processes returned by one query.
pub const MAX_RM_PROCESSES: usize = 1024;

/// Bounded retries when the affected-process list grows between calls.
const MAX_GETLIST_ATTEMPTS: usize = 5;

/// Restart Manager application classification (`RM_APP_TYPE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RmAppKind {
    /// `RmUnknownApp`
    Unknown,
    /// `RmMainWindow` – interactive application with a top-level window.
    MainWindow,
    /// `RmOtherWindow` – application without a main window.
    OtherWindow,
    /// `RmService` – Windows service.
    Service,
    /// `RmExplorer` – the Windows Explorer shell.
    Explorer,
    /// `RmConsole` – console application.
    Console,
    /// `RmCritical` – process Restart Manager considers critical to the OS.
    Critical,
    /// Any other value.
    Other(i32),
}

impl RmAppKind {
    fn from_raw(value: i32) -> Self {
        match value {
            0 => Self::Unknown,
            1 => Self::MainWindow,
            2 => Self::OtherWindow,
            3 => Self::Service,
            4 => Self::Explorer,
            5 => Self::Console,
            1000 => Self::Critical,
            other => Self::Other(other),
        }
    }
}

/// A process reported by Restart Manager as using one of the queried files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileLockingProcess {
    /// Process ID.
    pub pid: u32,
    /// Process creation time as a FILETIME (100 ns ticks since 1601 UTC).
    /// Pass it to [`crate::WindowsPlatform::suspend_process_verified`] so a
    /// recycled PID is never acted upon.
    pub start_time: u64,
    /// Friendly application name reported by Restart Manager.
    pub app_name: String,
    /// Service short name, if the process hosts a service.
    pub service_short_name: String,
    /// Restart Manager classification.
    pub app_kind: RmAppKind,
    /// Terminal Services session of the process.
    pub session_id: u32,
}

/// Converts a FILETIME into a single `u64` tick count.
#[must_use]
pub(crate) fn filetime_to_u64(ft: FILETIME) -> u64 {
    (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
}

fn utf16_until_nul(units: &[u16]) -> String {
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    String::from_utf16_lossy(units.get(..end).unwrap_or_default())
}

/// RAII Restart Manager session (`RmEndSession` on drop).
struct RmSession {
    handle: u32,
}

impl RmSession {
    fn start() -> Result<Self, S8Error> {
        let mut handle = 0u32;
        let mut key = [0u16; CCH_RM_SESSION_KEY as usize + 1];
        // SAFETY: `handle` is a valid out-pointer and `key` is a writable
        // buffer of CCH_RM_SESSION_KEY + 1 UTF-16 units, as the API requires.
        // Flags must be 0.
        let rc = unsafe { RmStartSession(&mut handle, 0, key.as_mut_ptr()) };
        if rc != ERROR_SUCCESS {
            return Err(S8Error::Platform(format!(
                "RmStartSession failed with Win32 error {rc}"
            )));
        }
        Ok(Self { handle })
    }
}

impl Drop for RmSession {
    fn drop(&mut self) {
        // SAFETY: `handle` is a session handle returned by a successful
        // `RmStartSession` and is ended exactly once, here.
        unsafe {
            RmEndSession(self.handle);
        }
    }
}

/// Returns the processes that currently have any of `paths` open.
///
/// Paths that do not exist are accepted (Restart Manager simply reports no
/// user for them). The caller's own process is included if it holds a file;
/// filter it out where appropriate.
///
/// # Errors
/// [`S8Error::Platform`] if more than [`MAX_RM_RESOURCES`] paths are given or
/// a Restart Manager call fails.
pub fn processes_using_files(paths: &[PathBuf]) -> Result<Vec<FileLockingProcess>, S8Error> {
    if paths.is_empty() {
        return Ok(Vec::new());
    }
    if paths.len() > MAX_RM_RESOURCES {
        return Err(S8Error::Platform(format!(
            "too many files for one Restart Manager query ({} > {MAX_RM_RESOURCES})",
            paths.len()
        )));
    }

    // Restart Manager expects ordinary DOS paths (not the `\\?\` form).
    let wide: Vec<WidePath> = paths
        .iter()
        .map(|p| absolute_path(p).and_then(|abs| WidePath::from_os_str(abs.as_os_str())))
        .collect::<Result<_, _>>()?;
    let pointers: Vec<*const u16> = wide.iter().map(WidePath::as_ptr).collect();
    let count = u32::try_from(pointers.len()).unwrap_or(u32::MAX);

    let session = RmSession::start()?;

    // SAFETY: `session.handle` is a live session. `pointers` holds `count`
    // pointers to NUL-terminated UTF-16 strings owned by `wide`, which
    // outlives the call. No applications or services are registered, so the
    // corresponding array pointers are null with zero counts.
    let rc = unsafe {
        RmRegisterResources(
            session.handle,
            count,
            pointers.as_ptr(),
            0,
            ptr::null(),
            0,
            ptr::null(),
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(S8Error::Platform(format!(
            "RmRegisterResources failed with Win32 error {rc}"
        )));
    }

    let mut capacity = 16usize;
    for _ in 0..MAX_GETLIST_ATTEMPTS {
        let mut infos = vec![RM_PROCESS_INFO::default(); capacity];
        let mut needed = 0u32;
        let mut returned = u32::try_from(infos.len()).unwrap_or(0);
        let mut reasons = 0u32;
        // SAFETY: `infos` is a writable array of exactly `returned` elements;
        // `needed`, `returned` and `reasons` are valid out-pointers. The API
        // writes at most `returned` entries and reports the real count.
        let rc = unsafe {
            RmGetList(
                session.handle,
                &mut needed,
                &mut returned,
                infos.as_mut_ptr(),
                &mut reasons,
            )
        };
        match rc {
            ERROR_SUCCESS => {
                infos.truncate((returned as usize).min(capacity));
                return Ok(infos.iter().map(convert_info).collect());
            }
            ERROR_MORE_DATA => {
                let wanted = (needed as usize).saturating_add(4);
                if wanted > MAX_RM_PROCESSES {
                    return Err(S8Error::Platform(format!(
                        "Restart Manager reported {needed} processes (limit {MAX_RM_PROCESSES})"
                    )));
                }
                capacity = wanted.max(capacity);
            }
            other => {
                return Err(S8Error::Platform(format!(
                    "RmGetList failed with Win32 error {other}"
                )));
            }
        }
    }
    Err(S8Error::Platform(
        "Restart Manager process list kept changing; giving up".to_string(),
    ))
}

fn convert_info(info: &RM_PROCESS_INFO) -> FileLockingProcess {
    FileLockingProcess {
        pid: info.Process.dwProcessId,
        start_time: filetime_to_u64(info.Process.ProcessStartTime),
        app_name: utf16_until_nul(&info.strAppName),
        service_short_name: utf16_until_nul(&info.strServiceShortName),
        app_kind: RmAppKind::from_raw(info.ApplicationType),
        session_id: info.TSSessionId,
    }
}

/// Convenience wrapper for a single file.
///
/// # Errors
/// See [`processes_using_files`].
pub fn processes_using_file(path: &Path) -> Result<Vec<FileLockingProcess>, S8Error> {
    processes_using_files(&[path.to_path_buf()])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_packing() {
        let ft = FILETIME {
            dwLowDateTime: 0x89AB_CDEF,
            dwHighDateTime: 0x0123_4567,
        };
        assert_eq!(filetime_to_u64(ft), 0x0123_4567_89AB_CDEF);
    }

    #[test]
    fn nul_terminated_names() {
        let mut units = [0u16; 8];
        for (slot, u) in units.iter_mut().zip("cmd.exe".encode_utf16()) {
            *slot = u;
        }
        assert_eq!(utf16_until_nul(&units), "cmd.exe");
        assert_eq!(utf16_until_nul(&[]), "");
    }

    #[test]
    fn app_kind_mapping() {
        assert_eq!(RmAppKind::from_raw(3), RmAppKind::Service);
        assert_eq!(RmAppKind::from_raw(1000), RmAppKind::Critical);
        assert_eq!(RmAppKind::from_raw(77), RmAppKind::Other(77));
    }

    #[test]
    fn empty_and_oversized_queries() {
        assert!(processes_using_files(&[]).expect("empty ok").is_empty());
        let many: Vec<PathBuf> = (0..=MAX_RM_RESOURCES)
            .map(|i| PathBuf::from(format!(r"C:\nonexistent\{i}.txt")))
            .collect();
        assert!(processes_using_files(&many).is_err());
    }
}
