// SPDX-License-Identifier: MPL-2.0

//! Emergency process freeze / resume / termination.
//!
//! Safety rails (A1: zero-BSOD design):
//! * PID 0 (System Idle), PID 4 (System) and the guard's own PID are refused.
//! * Processes marked critical by Windows (`IsProcessCritical`, e.g. csrss,
//!   wininit, smss) are refused: terminating one bugchecks the machine.
//! * FC-09 hard protection list: system-core, desktop-shell, security and
//!   Studio0808 Guard processes are refused **by image name**
//!   ([`PROTECTED_PROCESS_NAMES`], [`is_protected_process_name`]). The name
//!   is read from the very handle that would be acted upon, and an image
//!   name that cannot be determined is treated as protected (fail closed).
//! * Every action is performed on the *same* handle that was checked, so PID
//!   reuse between the check and the action cannot redirect it. Callers that
//!   learnt the PID from another source (Restart Manager) can additionally
//!   pin the expected process creation time
//!   ([`suspend_process_verified`]).

use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{FromRawHandle, OwnedHandle, RawHandle};
use std::path::{Path, PathBuf};

use s8guard_types::S8Error;
use windows_sys::Win32::Foundation::{FILETIME, HANDLE};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, IsProcessCritical, OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME,
    PROCESS_TERMINATE,
};

use crate::restart_manager::filetime_to_u64;
use crate::win_util::raw_handle;

// `NtSuspendProcess` / `NtResumeProcess` are exported by ntdll.dll on every
// supported Windows version but are not part of the Win32 SDK headers.
// `windows-link` imports them via raw-dylib, so no ntdll import library is
// needed on either the GNU or MSVC toolchain.
mod ntdll {
    use windows_sys::Win32::Foundation::HANDLE;

    windows_link::link!("ntdll.dll" "system" fn NtSuspendProcess(processhandle: HANDLE) -> i32);
    windows_link::link!("ntdll.dll" "system" fn NtResumeProcess(processhandle: HANDLE) -> i32);
}

/// Exit code passed to `TerminateProcess` for processes killed by the guard.
pub const TERMINATION_EXIT_CODE: u32 = 0x0808;

/// PID 0 = System Idle Process, PID 4 = System (kernel).
const PROTECTED_SYSTEM_PIDS: [u32; 2] = [0, 4];

/// Maximum UTF-16 length of a process image path we read.
const MAX_IMAGE_PATH_UNITS: usize = 32_768;

/// Image names that are **never** suspended or terminated by Studio0808 Guard,
/// whatever evidence points at them (FC-09 hard protection list).
///
/// Covers the Windows kernel/session core, the desktop shell, the search
/// indexer (which legitimately opens decoy files) and Microsoft Defender
/// (A1: peaceful coexistence). A process using one of these names is only
/// ever reported, never frozen; callers should surface a masquerade warning
/// when such a name runs from an unexpected directory.
pub const PROTECTED_PROCESS_NAMES: &[&str] = &[
    // Kernel and session core.
    "system",
    "registry",
    "secure system",
    "memory compression",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "svchost.exe",
    "fontdrvhost.exe",
    "dwm.exe",
    // Desktop shell.
    "explorer.exe",
    "sihost.exe",
    "ctfmon.exe",
    "taskhostw.exe",
    "runtimebroker.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "searchhost.exe",
    "textinputhost.exe",
    // Windows Search indexer (opens user documents, including decoys).
    "searchindexer.exe",
    "searchprotocolhost.exe",
    "searchfilterhost.exe",
    // Microsoft Defender / Windows Security (A1 coexistence).
    "msmpeng.exe",
    "nissrv.exe",
    "mpdefendercoreservice.exe",
    "securityhealthservice.exe",
    "securityhealthsystray.exe",
];

/// Image-name prefix of Studio0808 Guard's own executables.
const SELF_PRODUCT_PREFIX: &str = "s8guard";

/// Identity of a running process, read through a query handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessIdentity {
    /// Process ID.
    pub pid: u32,
    /// Full Win32 path of the process image.
    pub image_path: PathBuf,
    /// File name of the image (e.g. `explorer.exe`).
    pub image_name: String,
    /// Creation time as FILETIME ticks (matches Restart Manager's start time).
    pub creation_time: u64,
}

/// `true` if `image_name` is on the hard protection list (case-insensitive).
///
/// Also protects Studio0808 Guard's own binaries (`s8guard-*.exe`). Name-based
/// protection is intentionally fail-safe: a malicious process that names
/// itself `svchost.exe` is still never frozen automatically, only reported.
#[must_use]
pub fn is_protected_process_name(image_name: &str) -> bool {
    let lower = image_name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }
    if lower.starts_with(SELF_PRODUCT_PREFIX) {
        return true;
    }
    PROTECTED_PROCESS_NAMES.contains(&lower.as_str())
}

fn ensure_pid_allowed(pid: u32, action: &str) -> Result<(), S8Error> {
    if PROTECTED_SYSTEM_PIDS.contains(&pid) {
        return Err(S8Error::Platform(format!(
            "refusing to {action} protected system process (pid {pid})"
        )));
    }
    if pid == std::process::id() {
        return Err(S8Error::Platform(format!(
            "refusing to {action} the Studio0808 Guard process itself (pid {pid})"
        )));
    }
    Ok(())
}

pub(crate) fn open_process(pid: u32, access: u32, action: &str) -> Result<OwnedHandle, S8Error> {
    // SAFETY: `OpenProcess` takes only plain integers; it returns either null
    // or a new process handle that nobody else owns.
    let raw: HANDLE = unsafe { OpenProcess(access, 0, pid) };
    if raw.is_null() {
        return Err(S8Error::Platform(format!(
            "cannot open process {pid} to {action}: {}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: `raw` is a valid, exclusively owned handle just returned by
    // `OpenProcess`; `OwnedHandle` closes it exactly once on drop.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw as RawHandle) })
}

fn ensure_not_critical(process: &OwnedHandle, pid: u32, action: &str) -> Result<(), S8Error> {
    let mut critical = 0;
    // SAFETY: `process` is a live handle opened with
    // PROCESS_QUERY_LIMITED_INFORMATION; `critical` is a valid out-pointer.
    let ok = unsafe { IsProcessCritical(raw_handle(process), &mut critical) };
    if ok == 0 {
        // Fail closed: if criticality cannot be established, do not act.
        return Err(S8Error::Platform(format!(
            "cannot determine whether process {pid} is critical before {action}: {}",
            io::Error::last_os_error()
        )));
    }
    if critical != 0 {
        return Err(S8Error::Platform(format!(
            "refusing to {action} Windows critical process (pid {pid})"
        )));
    }
    Ok(())
}

pub(crate) fn image_path_of(process: &OwnedHandle) -> io::Result<PathBuf> {
    let mut buf = vec![0u16; 1024];
    loop {
        let mut len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        // SAFETY: `process` is a live handle with (at least)
        // PROCESS_QUERY_LIMITED_INFORMATION; `buf` is a writable buffer of
        // exactly `len` UTF-16 units and `len` a valid in/out pointer. On
        // success the API stores the number of units written (excluding NUL).
        let ok = unsafe {
            QueryFullProcessImageNameW(
                raw_handle(process),
                PROCESS_NAME_WIN32,
                buf.as_mut_ptr(),
                &mut len,
            )
        };
        if ok != 0 {
            buf.truncate((len as usize).min(buf.len()));
            return Ok(PathBuf::from(OsString::from_wide(&buf)));
        }
        let err = io::Error::last_os_error();
        // ERROR_INSUFFICIENT_BUFFER (122): grow within a hard bound.
        if err.raw_os_error() == Some(122) && buf.len() < MAX_IMAGE_PATH_UNITS {
            let grown = (buf.len() * 4).min(MAX_IMAGE_PATH_UNITS);
            buf.resize(grown, 0);
            continue;
        }
        return Err(err);
    }
}

pub(crate) fn creation_time_of(process: &OwnedHandle) -> io::Result<u64> {
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: `process` is a live handle with PROCESS_QUERY_LIMITED_INFORMATION
    // and all four arguments are valid, writable FILETIME out-pointers.
    let ok = unsafe {
        GetProcessTimes(
            raw_handle(process),
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(filetime_to_u64(creation))
}

fn identity_from_handle(process: &OwnedHandle, pid: u32) -> Result<ProcessIdentity, S8Error> {
    let image_path = image_path_of(process).map_err(|err| {
        S8Error::Platform(format!("cannot read image path of process {pid}: {err}"))
    })?;
    let creation_time = creation_time_of(process).map_err(|err| {
        S8Error::Platform(format!("cannot read creation time of process {pid}: {err}"))
    })?;
    let image_name = image_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok(ProcessIdentity {
        pid,
        image_path,
        image_name,
        creation_time,
    })
}

/// Reads the identity (image path, creation time) of `pid`.
///
/// # Errors
/// [`S8Error::Platform`] if the process cannot be opened or queried.
pub fn query_process_identity(pid: u32) -> Result<ProcessIdentity, S8Error> {
    let process = open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION, "query")?;
    identity_from_handle(&process, pid)
}

/// `true` if `image_path` is one of this product's own executables, i.e. an
/// `s8guard*` binary in the same directory as the running guard executable.
#[must_use]
pub fn is_self_product_image(image_path: &Path) -> bool {
    let Some(name) = image_path.file_name().map(|n| n.to_string_lossy()) else {
        return false;
    };
    if !name.to_ascii_lowercase().starts_with(SELF_PRODUCT_PREFIX) {
        return false;
    }
    let Ok(current) = std::env::current_exe() else {
        return false;
    };
    match (current.parent(), image_path.parent()) {
        (Some(a), Some(b)) => a
            .to_string_lossy()
            .eq_ignore_ascii_case(&b.to_string_lossy()),
        _ => false,
    }
}

/// Checks the hard protection list (and optional creation-time pin) on the
/// handle that is about to be acted upon.
fn ensure_not_protected_identity(
    process: &OwnedHandle,
    pid: u32,
    action: &str,
    expected_creation_time: Option<u64>,
) -> Result<(), S8Error> {
    // Fail closed: an unreadable identity is never acted upon.
    let identity = identity_from_handle(process, pid)?;
    if let Some(expected) = expected_creation_time {
        if identity.creation_time != expected {
            return Err(S8Error::Platform(format!(
                "refusing to {action} pid {pid}: process identity changed (PID reuse)"
            )));
        }
    }
    if is_protected_process_name(&identity.image_name) {
        return Err(S8Error::Platform(format!(
            "refusing to {action} protected process {} (pid {pid})",
            identity.image_name
        )));
    }
    Ok(())
}

fn check_ntstatus(status: i32, api: &str, pid: u32) -> Result<(), S8Error> {
    if status < 0 {
        return Err(S8Error::Platform(format!(
            "{api} failed for pid {pid}: NTSTATUS 0x{:08X}",
            status as u32
        )));
    }
    Ok(())
}

/// Freezes every thread of `pid` (`NtSuspendProcess`).
pub(crate) fn suspend_process(pid: u32) -> Result<(), S8Error> {
    suspend_process_verified(pid, None)
}

/// Freezes `pid` only if it passes every safety rail and, when
/// `expected_creation_time` is given, is still the same process instance.
pub(crate) fn suspend_process_verified(
    pid: u32,
    expected_creation_time: Option<u64>,
) -> Result<(), S8Error> {
    let action = "suspend";
    ensure_pid_allowed(pid, action)?;
    let process = open_process(
        pid,
        PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION,
        action,
    )?;
    ensure_not_critical(&process, pid, action)?;
    ensure_not_protected_identity(&process, pid, action, expected_creation_time)?;
    // SAFETY: `process` is a live handle with PROCESS_SUSPEND_RESUME access,
    // borrowed for the duration of the call; the function has no other inputs.
    let status = unsafe { ntdll::NtSuspendProcess(raw_handle(&process)) };
    check_ntstatus(status, "NtSuspendProcess", pid)
}

/// Thaws a process previously frozen by [`suspend_process`] (`NtResumeProcess`).
pub(crate) fn resume_process(pid: u32) -> Result<(), S8Error> {
    let action = "resume";
    ensure_pid_allowed(pid, action)?;
    let process = open_process(pid, PROCESS_SUSPEND_RESUME, action)?;
    // SAFETY: `process` is a live handle with PROCESS_SUSPEND_RESUME access,
    // borrowed for the duration of the call; the function has no other inputs.
    let status = unsafe { ntdll::NtResumeProcess(raw_handle(&process)) };
    check_ntstatus(status, "NtResumeProcess", pid)
}

/// Terminates `pid` with [`TERMINATION_EXIT_CODE`].
pub(crate) fn terminate_process(pid: u32) -> Result<(), S8Error> {
    terminate_process_verified(pid, None)
}

/// Terminates `pid` only if it passes every safety rail and, when
/// `expected_creation_time` is given, is still the same process instance.
pub(crate) fn terminate_process_verified(
    pid: u32,
    expected_creation_time: Option<u64>,
) -> Result<(), S8Error> {
    let action = "terminate";
    ensure_pid_allowed(pid, action)?;
    let process = open_process(
        pid,
        PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
        action,
    )?;
    ensure_not_critical(&process, pid, action)?;
    ensure_not_protected_identity(&process, pid, action, expected_creation_time)?;
    // SAFETY: `process` is a live handle with PROCESS_TERMINATE access,
    // borrowed for the duration of the call.
    let ok = unsafe { TerminateProcess(raw_handle(&process), TERMINATION_EXIT_CODE) };
    if ok == 0 {
        return Err(S8Error::Platform(format!(
            "TerminateProcess failed for pid {pid}: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_pids_are_rejected_before_any_syscall() {
        for pid in [0, 4, std::process::id()] {
            assert!(matches!(
                ensure_pid_allowed(pid, "test"),
                Err(S8Error::Platform(_))
            ));
        }
        assert!(ensure_pid_allowed(1234, "test").is_ok());
    }

    #[test]
    fn negative_ntstatus_is_an_error() {
        assert!(check_ntstatus(0, "Nt", 1).is_ok());
        assert!(check_ntstatus(0x0000_0103, "Nt", 1).is_ok()); // STATUS_PENDING (success class)
        assert!(check_ntstatus(0xC000_0022_u32 as i32, "Nt", 1).is_err()); // ACCESS_DENIED
    }

    #[test]
    fn hard_protection_list_covers_card_requirements() {
        for name in [
            "explorer.exe",
            "EXPLORER.EXE",
            "svchost.exe",
            "csrss.exe",
            "lsass.exe",
            "services.exe",
            "dwm.exe",
            "SearchIndexer.exe",
            "smss.exe",
            "wininit.exe",
            "System",
            "MsMpEng.exe",
            "s8guard-daemon.exe",
            "s8guard-ui.exe",
            "",
        ] {
            assert!(is_protected_process_name(name), "{name} must be protected");
        }
        for name in ["ransom_sim.exe", "cmd.exe", "PING.EXE", "notepad.exe"] {
            assert!(
                !is_protected_process_name(name),
                "{name} must not be protected"
            );
        }
    }

    #[test]
    fn own_identity_is_readable() {
        let me = query_process_identity(std::process::id()).expect("own identity");
        assert!(me.creation_time > 0);
        assert!(me.image_path.is_absolute());
        assert!(!me.image_name.is_empty());
    }
}
