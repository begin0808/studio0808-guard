// SPDX-License-Identifier: MPL-2.0

//! User-mode Windows process creation monitor for FC-10 Behavior Shield.
//!
//! Architecture & graceful privilege degradation:
//! - Uses `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)` snapshot differencing
//!   paired with per-process `(pid, creation_time)` tracking (`GetProcessTimes`)
//!   to detect brand-new process spawns and recycled PIDs without a kernel driver
//!   (A1: zero-BSOD design).
//! - For every newly observed process, reads:
//!   - Full Win32 image path (`QueryFullProcessImageNameW`),
//!   - Exact command line via `NtQueryInformationProcess(ProcessCommandLineInformation)`
//!     which requires only `PROCESS_QUERY_LIMITED_INFORMATION` (works cleanly across
//!     x64/WOW64 without `PROCESS_VM_READ` or remote PEB pointer dereferencing),
//!   - Parent executable name (resolved from the live snapshot and prior baseline),
//!   - Owning account (`OpenProcessToken` + `GetTokenInformation(TokenUser)` +
//!     `LookupAccountSidW`, falling back to `ConvertSidToStringSidW`).
//! - Graceful degradation under non-elevated accounts: detects whether the current
//!   process runs elevated/SYSTEM ([`MonitorPrivilegeMode::Elevated`]) or as a
//!   standard user ([`MonitorPrivilegeMode::StandardUser`]). Processes whose
//!   handles cannot be opened (`ERROR_ACCESS_DENIED`) are silently cached with
//!   their Toolhelp32 name (still usable as parent names) without error spam or
//!   crashes.

use std::collections::HashMap;
use std::io;
use std::mem::{align_of, size_of};
use std::os::windows::io::{FromRawHandle, OwnedHandle, RawHandle};
use std::path::PathBuf;
use std::ptr;

use s8guard_types::S8Error;
use windows_sys::Win32::Foundation::{
    LocalFree, ERROR_INSUFFICIENT_BUFFER, HANDLE, HLOCAL, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    GetTokenInformation, LookupAccountSidW, TokenElevation, TokenUser, PSID, SID_NAME_USE,
    TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::process::{creation_time_of, image_path_of, open_process};
use crate::win_util::raw_handle;

mod ntdll {
    use core::ffi::c_void;
    use windows_sys::Win32::Foundation::HANDLE;

    windows_link::link!(
        "ntdll.dll" "system" fn NtQueryInformationProcess(
            processhandle: HANDLE,
            processinformationclass: u32,
            processinformation: *mut c_void,
            processinformationlength: u32,
            returnlength: *mut u32
        ) -> i32
    );
}

/// `ProcessCommandLineInformation` (`PROCESSINFOCLASS = 60`, Windows 8.1+).
const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;

/// NTSTATUS values indicating the caller's output buffer was too small.
const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005_u32 as i32;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023_u32 as i32;

/// Hard upper bound (128 KiB) for `ProcessCommandLineInformation` buffer
/// allocation (Windows command lines are capped at 32,767 UTF-16 code units).
const MAX_CMDLINE_BUFFER_BYTES: usize = 128 * 1024;

/// Hard upper bound (8 KiB) for `GetTokenInformation(TokenUser)` buffers.
const MAX_TOKEN_USER_BYTES: usize = 8 * 1024;

/// Hard upper bound (1024 UTF-16 units) for `LookupAccountSidW` name/domain.
const MAX_ACCOUNT_NAME_UNITS: usize = 1024;

/// Hard upper bound on entries iterated from a single Toolhelp32 snapshot.
const MAX_SNAPSHOT_PROCESSES: usize = 65_536;

/// Well-known SID for `NT AUTHORITY\SYSTEM`.
const SYSTEM_SID: &str = "S-1-5-18";

/// `UNICODE_STRING` layout returned inline by `ProcessCommandLineInformation`.
#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

/// RAII owner for a `LocalAlloc`-allocated NUL-terminated UTF-16 string.
struct LocalWideString(*mut u16);

impl LocalWideString {
    fn to_string_lossy(&self) -> Option<String> {
        if self.0.is_null() {
            return None;
        }
        let mut len = 0usize;
        while len < MAX_ACCOUNT_NAME_UNITS {
            // SAFETY: `self.0` was returned by `ConvertSidToStringSidW` as a
            // NUL-terminated UTF-16 string owned by `self`. We stop at the
            // first NUL or `MAX_ACCOUNT_NAME_UNITS`.
            let ch = unsafe { *self.0.add(len) };
            if ch == 0 {
                break;
            }
            len += 1;
        }
        // SAFETY: `len` UTF-16 units starting at `self.0` precede the NUL
        // terminator within the live `LocalAlloc` buffer.
        let slice = unsafe { std::slice::from_raw_parts(self.0, len) };
        Some(String::from_utf16_lossy(slice))
    }
}

impl Drop for LocalWideString {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated via `LocalAlloc` by
            // `ConvertSidToStringSidW` and is owned exclusively by `self`.
            unsafe {
                LocalFree(self.0 as HLOCAL);
            }
            self.0 = ptr::null_mut();
        }
    }
}

/// Effective privilege level of the running [`ProcessMonitor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MonitorPrivilegeMode {
    /// Running elevated (Administrator) or as `NT AUTHORITY\SYSTEM`: full
    /// cross-session process visibility.
    Elevated,
    /// Running as a standard (non-elevated) user: gracefully monitors
    /// accessible user-session processes and silently skips higher-privilege
    /// system processes.
    StandardUser,
}

/// Snapshot metadata for a newly observed process creation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedProcessSpawn {
    /// Spawned process ID.
    pub pid: u32,
    /// Parent process ID.
    pub ppid: u32,
    /// Creation time as Win32 FILETIME ticks (matches `ProcessIdentity.creation_time`
    /// for PID-reuse-safe [`crate::WindowsPlatform::suspend_process_verified`]).
    pub creation_time: u64,
    /// Parent executable name (empty if unknown).
    pub parent_name: String,
    /// Full Win32 executable path (falls back to Toolhelp32 `szExeFile` if needed).
    pub image_path: PathBuf,
    /// Executable file name (e.g. `powershell.exe`).
    pub image_name: String,
    /// Full command line read from `ProcessCommandLineInformation` (empty if inaccessible).
    pub command_line: String,
    /// Process owner (`DOMAIN\User` or SID string; empty if inaccessible).
    pub user: String,
}

#[derive(Debug, Clone)]
struct SnapshotEntry {
    pid: u32,
    ppid: u32,
    exe_name: String,
}

#[derive(Debug, Clone)]
struct KnownProcess {
    /// `0` when the process could not be opened due to privilege boundaries.
    creation_time: u64,
    image_name: String,
}

/// Stateful user-mode Windows process creation monitor backed by Toolhelp32
/// snapshot differencing and `NtQueryInformationProcess`.
pub struct ProcessMonitor {
    privilege_mode: MonitorPrivilegeMode,
    known: HashMap<u32, KnownProcess>,
}

impl ProcessMonitor {
    /// Initializes the monitor and captures the current process table as a
    /// baseline (existing processes are indexed for parent resolution and will
    /// not emit spurious spawn alerts).
    ///
    /// # Errors
    /// [`S8Error::Io`] if the initial Toolhelp32 snapshot fails.
    pub fn new() -> Result<Self, S8Error> {
        let privilege_mode = detect_privilege_mode();
        let snapshot = take_process_snapshot()?;
        let mut known = HashMap::with_capacity(snapshot.len());

        for entry in snapshot {
            if matches!(entry.pid, 0 | 4) {
                known.insert(
                    entry.pid,
                    KnownProcess {
                        creation_time: 0,
                        image_name: entry.exe_name,
                    },
                );
                continue;
            }
            let creation_time = open_process(
                entry.pid,
                PROCESS_QUERY_LIMITED_INFORMATION,
                "baseline process monitor",
            )
            .ok()
            .and_then(|h| creation_time_of(&h).ok())
            .unwrap_or(0);
            known.insert(
                entry.pid,
                KnownProcess {
                    creation_time,
                    image_name: entry.exe_name,
                },
            );
        }

        Ok(Self {
            privilege_mode,
            known,
        })
    }

    /// Returns the detected privilege mode (`Elevated` vs `StandardUser`).
    #[must_use]
    pub fn privilege_mode(&self) -> MonitorPrivilegeMode {
        self.privilege_mode
    }

    /// Returns the number of live processes currently tracked in the baseline.
    #[must_use]
    pub fn tracked_process_count(&self) -> usize {
        self.known.len()
    }

    /// Polls the OS process table and returns every process spawned (or PID
    /// recycled with a different creation time) since the previous poll.
    ///
    /// Inaccessible higher-privilege processes are silently recorded with
    /// their Toolhelp32 filename and skipped without error.
    ///
    /// # Errors
    /// [`S8Error::Io`] if `CreateToolhelp32Snapshot` fails.
    pub fn poll_new_processes(&mut self) -> Result<Vec<ObservedProcessSpawn>, S8Error> {
        let snapshot = take_process_snapshot()?;
        let snapshot_names: HashMap<u32, &str> = snapshot
            .iter()
            .map(|e| (e.pid, e.exe_name.as_str()))
            .collect();

        let mut next_known = HashMap::with_capacity(snapshot.len());
        let mut spawns = Vec::new();

        for entry in &snapshot {
            if matches!(entry.pid, 0 | 4) {
                next_known.insert(
                    entry.pid,
                    KnownProcess {
                        creation_time: 0,
                        image_name: entry.exe_name.clone(),
                    },
                );
                continue;
            }

            let Ok(handle) = open_process(
                entry.pid,
                PROCESS_QUERY_LIMITED_INFORMATION,
                "monitor process",
            ) else {
                // Gracefully ignore higher-privilege or already-exited processes
                // while retaining their Toolhelp32 name for parent resolution.
                next_known.insert(
                    entry.pid,
                    KnownProcess {
                        creation_time: 0,
                        image_name: entry.exe_name.clone(),
                    },
                );
                continue;
            };

            let Ok(creation_time) = creation_time_of(&handle) else {
                next_known.insert(
                    entry.pid,
                    KnownProcess {
                        creation_time: 0,
                        image_name: entry.exe_name.clone(),
                    },
                );
                continue;
            };

            // Fast path: already seen this exact (pid, creation_time) instance.
            if let Some(prev) = self.known.get(&entry.pid) {
                if prev.creation_time == creation_time && creation_time != 0 {
                    next_known.insert(entry.pid, prev.clone());
                    continue;
                }
            }

            let image_path =
                image_path_of(&handle).unwrap_or_else(|_| PathBuf::from(&entry.exe_name));
            let image_name = image_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| entry.exe_name.clone());

            let command_line =
                query_command_line_from_handle(&handle).unwrap_or_else(|_| String::new());
            let user = query_user_from_handle(&handle).unwrap_or_else(|_| String::new());

            let parent_name = self
                .known
                .get(&entry.ppid)
                .map(|p| p.image_name.clone())
                .or_else(|| snapshot_names.get(&entry.ppid).map(|s| (*s).to_string()))
                .unwrap_or_default();

            next_known.insert(
                entry.pid,
                KnownProcess {
                    creation_time,
                    image_name: image_name.clone(),
                },
            );

            spawns.push(ObservedProcessSpawn {
                pid: entry.pid,
                ppid: entry.ppid,
                creation_time,
                parent_name,
                image_path,
                image_name,
                command_line,
                user,
            });
        }

        self.known = next_known;
        Ok(spawns)
    }
}

/// Detects whether the current process is elevated (Administrator or SYSTEM)
/// or running as a standard user.
#[must_use]
pub fn detect_privilege_mode() -> MonitorPrivilegeMode {
    let mut raw_token: HANDLE = ptr::null_mut();
    // SAFETY: `GetCurrentProcess` returns the constant pseudo-handle `-1`
    // (never closed). `OpenProcessToken` writes a newly owned token handle
    // into `raw_token` when it returns non-zero.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) };
    if ok == 0 || raw_token.is_null() {
        return MonitorPrivilegeMode::StandardUser;
    }
    // SAFETY: `raw_token` is a newly opened token handle owned exclusively by
    // us; wrapping it in `OwnedHandle` ensures `CloseHandle` runs on drop.
    let token = unsafe { OwnedHandle::from_raw_handle(raw_token as RawHandle) };

    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut ret_len: u32 = 0;
    // SAFETY: `token` is a live `TOKEN_QUERY` handle and `elevation` is a
    // properly aligned, writable `TOKEN_ELEVATION` of exact size.
    let elev_ok = unsafe {
        GetTokenInformation(
            raw_handle(&token),
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    };
    if elev_ok != 0 && elevation.TokenIsElevated != 0 {
        return MonitorPrivilegeMode::Elevated;
    }

    if let Ok(sid) = query_token_sid_string(&token) {
        if sid.eq_ignore_ascii_case(SYSTEM_SID) {
            return MonitorPrivilegeMode::Elevated;
        }
    }

    MonitorPrivilegeMode::StandardUser
}

/// Queries the command line of `pid` using
/// `NtQueryInformationProcess(ProcessCommandLineInformation)`.
///
/// # Errors
/// [`S8Error::Platform`] if the process cannot be opened or queried.
pub fn query_process_command_line(pid: u32) -> Result<String, S8Error> {
    let handle = open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION, "query command line")?;
    query_command_line_from_handle(&handle)
}

/// Queries the owning account (`DOMAIN\User` or SID string) of `pid`.
///
/// # Errors
/// [`S8Error::Platform`] if the process or its token cannot be queried.
pub fn query_process_user(pid: u32) -> Result<String, S8Error> {
    let handle = open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION, "query process user")?;
    query_user_from_handle(&handle)
}

fn take_process_snapshot() -> Result<Vec<SnapshotEntry>, S8Error> {
    // SAFETY: `CreateToolhelp32Snapshot` takes plain integer flags; returns
    // `INVALID_HANDLE_VALUE` on failure or a freshly owned snapshot handle.
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        return Err(S8Error::Io(io::Error::last_os_error()));
    }
    // SAFETY: `raw` is a valid snapshot handle owned exclusively by us;
    // `OwnedHandle` closes it via `CloseHandle` on every exit path.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(raw as RawHandle) };

    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        cntUsage: 0,
        th32ProcessID: 0,
        th32DefaultHeapID: 0,
        th32ModuleID: 0,
        cntThreads: 0,
        th32ParentProcessID: 0,
        pcPriClassBase: 0,
        dwFlags: 0,
        szExeFile: [0u16; 260],
    };

    // SAFETY: `snapshot` is a live Toolhelp32 handle and `entry.dwSize` is
    // initialized to `size_of::<PROCESSENTRY32W>()`.
    let mut has_entry = unsafe { Process32FirstW(raw_handle(&snapshot), &mut entry) } != 0;
    let mut results = Vec::with_capacity(256);

    while has_entry && results.len() < MAX_SNAPSHOT_PROCESSES {
        let exe_len = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let exe_name = String::from_utf16_lossy(&entry.szExeFile[..exe_len]);
        results.push(SnapshotEntry {
            pid: entry.th32ProcessID,
            ppid: entry.th32ParentProcessID,
            exe_name,
        });

        // SAFETY: `snapshot` is still live and `entry` remains initialized
        // with `dwSize == size_of::<PROCESSENTRY32W>()`.
        has_entry = unsafe { Process32NextW(raw_handle(&snapshot), &mut entry) } != 0;
    }

    Ok(results)
}

fn query_command_line_from_handle(process: &OwnedHandle) -> Result<String, S8Error> {
    // `Vec<u64>` guarantees 8-byte alignment for `UNICODE_STRING` and `u16`.
    let mut buf: Vec<u64> = vec![0u64; 512]; // 4 KiB initial buffer.

    for _ in 0..3 {
        let byte_len = buf.len().saturating_mul(size_of::<u64>());
        let Ok(byte_len_u32) = u32::try_from(byte_len) else {
            break;
        };
        let mut return_len: u32 = 0;

        // SAFETY: `process` is a live handle with
        // `PROCESS_QUERY_LIMITED_INFORMATION`. `buf` is an owned, 8-byte-aligned
        // writable buffer of exactly `byte_len_u32` bytes, and `return_len` is
        // a valid out-pointer.
        let status = unsafe {
            ntdll::NtQueryInformationProcess(
                raw_handle(process),
                PROCESS_COMMAND_LINE_INFORMATION,
                buf.as_mut_ptr().cast(),
                byte_len_u32,
                &mut return_len,
            )
        };

        if status >= 0 {
            if byte_len < size_of::<UnicodeString>() {
                return Ok(String::new());
            }
            // SAFETY: `buf` is 8-byte aligned (>= `align_of::<UnicodeString>()`)
            // and has at least `size_of::<UnicodeString>()` initialized bytes
            // written by `NtQueryInformationProcess`.
            let us = unsafe { ptr::read(buf.as_ptr().cast::<UnicodeString>()) };
            if us.length == 0 || us.buffer.is_null() {
                return Ok(String::new());
            }

            let buf_start = buf.as_ptr() as usize;
            let buf_end = buf_start.saturating_add(byte_len);
            let ptr_addr = us.buffer as usize;
            let str_bytes = usize::from(us.length);

            // Strictly validate that the returned pointer + byte length lie
            // entirely within our owned buffer and respect `u16` alignment.
            if !str_bytes.is_multiple_of(2)
                || ptr_addr < buf_start
                || ptr_addr
                    .checked_add(str_bytes)
                    .is_none_or(|end| end > buf_end)
                || !ptr_addr.is_multiple_of(align_of::<u16>())
            {
                return Ok(String::new());
            }

            // SAFETY: `us.buffer` was just verified to be aligned to `u16` and
            // lie completely inside `[buf_start, buf_end)` of our live `buf`.
            let units = unsafe { std::slice::from_raw_parts(us.buffer, str_bytes / 2) };
            return Ok(String::from_utf16_lossy(units));
        }

        if matches!(
            status,
            STATUS_INFO_LENGTH_MISMATCH | STATUS_BUFFER_TOO_SMALL | STATUS_BUFFER_OVERFLOW
        ) {
            let needed = (return_len as usize)
                .max(byte_len.saturating_mul(2))
                .min(MAX_CMDLINE_BUFFER_BYTES);
            if needed <= byte_len {
                break;
            }
            buf.resize(needed.div_ceil(size_of::<u64>()), 0);
            continue;
        }

        return Err(S8Error::Platform(format!(
            "NtQueryInformationProcess(ProcessCommandLineInformation) failed: NTSTATUS 0x{:08X}",
            status as u32
        )));
    }

    Ok(String::new())
}

fn query_user_from_handle(process: &OwnedHandle) -> Result<String, S8Error> {
    let mut raw_token: HANDLE = ptr::null_mut();
    // SAFETY: `process` is a live handle borrowed for the call; on success,
    // `raw_token` receives a freshly owned token handle wrapped immediately in
    // `OwnedHandle`.
    let ok = unsafe { OpenProcessToken(raw_handle(process), TOKEN_QUERY, &mut raw_token) };
    if ok == 0 || raw_token.is_null() {
        return Err(S8Error::Io(io::Error::last_os_error()));
    }
    // SAFETY: `raw_token` is a valid, exclusively owned token handle.
    let token = unsafe { OwnedHandle::from_raw_handle(raw_token as RawHandle) };

    let mut buf: Vec<u64> = vec![0u64; 32]; // 256 bytes initial.
    let mut ret_len: u32 = 0;

    for _ in 0..2 {
        let byte_len = buf.len().saturating_mul(size_of::<u64>());
        // SAFETY: `token` is a live `TOKEN_QUERY` handle; `buf` is an owned,
        // 8-byte aligned writable buffer of `byte_len` bytes.
        let ok = unsafe {
            GetTokenInformation(
                raw_handle(&token),
                TokenUser,
                buf.as_mut_ptr().cast(),
                byte_len as u32,
                &mut ret_len,
            )
        };
        if ok != 0 {
            if byte_len < size_of::<TOKEN_USER>() {
                return Ok(String::new());
            }
            // SAFETY: `buf` is 8-byte aligned and holds a kernel-populated
            // `TOKEN_USER` struct whose `User.Sid` points inside `buf`.
            let token_user = unsafe { ptr::read(buf.as_ptr().cast::<TOKEN_USER>()) };
            let psid = token_user.User.Sid;
            if psid.is_null() {
                return Ok(String::new());
            }
            if let Some(account) = lookup_account_name(psid) {
                return Ok(account);
            }
            return Ok(sid_to_string(psid).unwrap_or_default());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            let needed = (ret_len as usize).min(MAX_TOKEN_USER_BYTES);
            if needed <= byte_len {
                return Err(S8Error::Io(err));
            }
            buf.resize(needed.div_ceil(size_of::<u64>()), 0);
            continue;
        }
        return Err(S8Error::Io(err));
    }

    Ok(String::new())
}

fn query_token_sid_string(token: &OwnedHandle) -> Result<String, S8Error> {
    let mut buf: Vec<u64> = vec![0u64; 32];
    let mut ret_len: u32 = 0;

    for _ in 0..2 {
        let byte_len = buf.len().saturating_mul(size_of::<u64>());
        // SAFETY: `token` is a live `TOKEN_QUERY` handle; `buf` is owned and
        // 8-byte aligned with length `byte_len`.
        let ok = unsafe {
            GetTokenInformation(
                raw_handle(token),
                TokenUser,
                buf.as_mut_ptr().cast(),
                byte_len as u32,
                &mut ret_len,
            )
        };
        if ok != 0 {
            if byte_len < size_of::<TOKEN_USER>() {
                return Ok(String::new());
            }
            // SAFETY: `buf` holds a valid `TOKEN_USER` initialized by
            // `GetTokenInformation`.
            let token_user = unsafe { ptr::read(buf.as_ptr().cast::<TOKEN_USER>()) };
            return Ok(sid_to_string(token_user.User.Sid).unwrap_or_default());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            let needed = (ret_len as usize).min(MAX_TOKEN_USER_BYTES);
            if needed <= byte_len {
                return Err(S8Error::Io(err));
            }
            buf.resize(needed.div_ceil(size_of::<u64>()), 0);
            continue;
        }
        return Err(S8Error::Io(err));
    }

    Ok(String::new())
}

fn lookup_account_name(psid: PSID) -> Option<String> {
    if psid.is_null() {
        return None;
    }
    let mut name_buf = vec![0u16; 256];
    let mut domain_buf = vec![0u16; 256];
    let mut sid_use: SID_NAME_USE = 0;

    for _ in 0..2 {
        let mut name_len = name_buf.len() as u32;
        let mut domain_len = domain_buf.len() as u32;
        // SAFETY: `psid` points to a valid SID inside the caller's live
        // `TOKEN_USER` buffer; `name_buf` and `domain_buf` are writable UTF-16
        // buffers of the lengths passed in `name_len` and `domain_len`.
        let ok = unsafe {
            LookupAccountSidW(
                ptr::null(),
                psid,
                name_buf.as_mut_ptr(),
                &mut name_len,
                domain_buf.as_mut_ptr(),
                &mut domain_len,
                &mut sid_use,
            )
        };
        if ok != 0 {
            let n = (name_len as usize).min(name_buf.len());
            let d = (domain_len as usize).min(domain_buf.len());
            let name = String::from_utf16_lossy(&name_buf[..n]);
            let domain = String::from_utf16_lossy(&domain_buf[..d]);
            return if domain.is_empty() {
                Some(name)
            } else {
                Some(format!(r"{domain}\{name}"))
            };
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            let need_n = (name_len as usize).min(MAX_ACCOUNT_NAME_UNITS);
            let need_d = (domain_len as usize).min(MAX_ACCOUNT_NAME_UNITS);
            if need_n <= name_buf.len() && need_d <= domain_buf.len() {
                return None;
            }
            if need_n > name_buf.len() {
                name_buf.resize(need_n, 0);
            }
            if need_d > domain_buf.len() {
                domain_buf.resize(need_d, 0);
            }
            continue;
        }
        return None;
    }
    None
}

fn sid_to_string(psid: PSID) -> Option<String> {
    if psid.is_null() {
        return None;
    }
    let mut raw_str: *mut u16 = ptr::null_mut();
    // SAFETY: `psid` points to a live SID inside the caller's `TOKEN_USER`
    // buffer. On success, `ConvertSidToStringSidW` allocates `raw_str` via
    // `LocalAlloc`, which is immediately wrapped in `LocalWideString` for RAII
    // `LocalFree`.
    let ok = unsafe { ConvertSidToStringSidW(psid, &mut raw_str) };
    if ok == 0 || raw_str.is_null() {
        return None;
    }
    let wide = LocalWideString(raw_str);
    wide.to_string_lossy()
}

#[cfg(test)]
mod tests {
    use std::process::{Command, Stdio};

    use super::*;

    #[test]
    fn current_process_cmdline_and_user_are_readable() {
        let pid = std::process::id();
        let cmdline = query_process_command_line(pid).expect("own command line");
        assert!(!cmdline.is_empty(), "own command line must be non-empty");

        let user = query_process_user(pid).expect("own process user");
        assert!(!user.is_empty(), "own process user must be non-empty");
    }

    #[test]
    fn monitor_detects_newly_spawned_child_with_command_line_and_parent() {
        let mut monitor = ProcessMonitor::new().expect("create monitor");
        assert!(monitor.tracked_process_count() > 0);
        // Immediate poll without spawns should not re-emit the baseline.
        let initial_spawns = monitor.poll_new_processes().expect("initial poll");
        assert!(
            !initial_spawns.iter().any(|s| s.pid == std::process::id()),
            "existing self process must not be reported as newly spawned"
        );

        // Spawn a harmless short-lived child with a unique marker argument.
        let marker = "S8GUARD_FC10_PAL_MONITOR_MARKER_98765";
        let mut child = Command::new("cmd.exe")
            .args(["/c", &format!("ping -n 3 127.0.0.1 >nul & rem {marker}")])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn harmless cmd child");
        let child_pid = child.id();

        let mut observed = None;
        for _ in 0..20 {
            let spawns = monitor.poll_new_processes().expect("poll");
            if let Some(found) = spawns.into_iter().find(|s| s.pid == child_pid) {
                observed = Some(found);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }

        let _ = child.kill();
        let _ = child.wait();

        let spawn = observed.expect("monitor must observe newly spawned child");
        assert_eq!(spawn.pid, child_pid);
        assert_eq!(spawn.ppid, std::process::id());
        assert!(spawn.creation_time > 0);
        assert!(
            spawn.image_name.eq_ignore_ascii_case("cmd.exe"),
            "unexpected image_name: {}",
            spawn.image_name
        );
        assert!(
            spawn.command_line.contains(marker),
            "expected command_line to contain marker, got: {}",
            spawn.command_line
        );
        assert!(!spawn.parent_name.is_empty());
        assert!(!spawn.user.is_empty());
    }
}
