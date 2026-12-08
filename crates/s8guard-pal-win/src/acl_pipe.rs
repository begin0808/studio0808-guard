// SPDX-License-Identifier: MPL-2.0

//! Windows SDDL / DACL security descriptor helpers for:
//! - Hardened local Named Pipe IPC servers (`PIPE_REJECT_REMOTE_CLIENTS`,
//!   explicitly denying `NETWORK` (`NU`) and `ANONYMOUS` (`AN`), granting full
//!   control to `SYSTEM` (`SY`) / `Administrators` (`BA`) and local read/write
//!   to `INTERACTIVE` (`IU`) / `Authenticated Users` (`AU`)).
//! - Handle-verified restricted directory DACLs for the quarantine vault and
//!   updater state directories (anti-reparse-point / anti-TOCTOU protected).
//! - Client PID inspection via `GetNamedPipeClientProcessId` for security audit
//!   logging.
//!
//! Every Win32 `LocalAlloc`-backed pointer is wrapped in an RAII guard calling
//! `LocalFree` on drop, and every handle is wrapped in `OwnedHandle`.

use std::ffi::OsStr;
use std::io;
use std::mem::size_of;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::Path;
use std::ptr;

use s8guard_types::S8Error;
use windows_sys::Win32::Foundation::{
    LocalFree, ERROR_CANCELLED, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, HANDLE, HLOCAL,
    INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    AccessCheck, CheckTokenMembership, CreateWellKnownSid, DuplicateToken,
    GetSecurityDescriptorDacl, GetTokenInformation, RevertToSelf, SecurityImpersonation,
    TokenElevation, TokenElevationType, TokenElevationTypeFull, TokenSessionId, TokenUser,
    WinBuiltinAdministratorsSid, ACL, DACL_SECURITY_INFORMATION, GENERIC_MAPPING,
    GROUP_SECURITY_INFORMATION, LABEL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    PRIVILEGE_SET, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
    SECURITY_MAX_SID_SIZE, TOKEN_DUPLICATE, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ALL_ACCESS, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_FLAG_OVERLAPPED, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX, READ_CONTROL, WRITE_DAC,
};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, GetNamedPipeClientProcessId, ImpersonateNamedPipeClient, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetCurrentThread, GetExitCodeProcess, OpenProcess,
    OpenProcessToken, OpenThreadToken, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};

use crate::fs_guard::ensure_no_reparse_components;
use crate::win_util::{
    absolute_path, create_file, handle_information, raw_handle, verify_handle_path, WidePath,
};

/// Default local Named Pipe endpoint for `s8guard-daemon` (`ARCHITECTURE.md` Section 7).
pub const DEFAULT_IPC_PIPE_NAME: &str = r"\\.\pipe\s8guard-ipc-v1";

/// Privileged admin-only local Named Pipe endpoint for machine-wide Windows writes
/// (`ResetHostsFile`, HKLM `ApplyPostureFix`) (`v1.11.0`, P3-10).
pub const ADMIN_IPC_PIPE_NAME: &str = r"\\.\pipe\s8guard-ipc-admin-v1";

/// Structured error prefix returned by `s8guard-daemon` when a machine-wide system
/// write arrives over the unprivileged standard pipe and requires UAC elevation (`v1.11.0`).
pub const ADMIN_ELEVATION_REQUIRED_PREFIX: &str = "ADMIN_ELEVATION_REQUIRED:";

/// Protected SDDL applied to the daemon's standard Named Pipe server instances:
/// - `D:P`: Protected DACL (blocks ACE inheritance).
/// - `(D;;GA;;;NU)`: Explicitly deny all access to `NT AUTHORITY\NETWORK`.
/// - `(D;;GA;;;AN)`: Explicitly deny all access to `ANONYMOUS LOGON`.
/// - `(A;;GA;;;SY)`: Full control for `NT AUTHORITY\SYSTEM`.
/// - `(A;;GA;;;BA)`: Full control for `BUILTIN\Administrators`.
/// - `(A;;GRGW;;;IU)`: Local read/write for `INTERACTIVE` desktop users.
/// - `(A;;GRGW;;;AU)`: Local read/write for non-network `Authenticated Users`
///   (combined with explicit `NU`/`AN` denies and `PIPE_REJECT_REMOTE_CLIENTS`).
pub const IPC_PIPE_SDDL: &str =
    "D:P(D;;GA;;;NU)(D;;GA;;;AN)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)(A;;GRGW;;;AU)";

/// Kernel-enforced High-Integrity Admin-only SDDL applied to [`ADMIN_IPC_PIPE_NAME`] (`v1.11.0`, P3-10):
/// - `D:P(D;;GA;;;NU)(D;;GA;;;AN)(A;;GA;;;SY)(A;;GRGW;;;BA)`: only `SYSTEM` and `Administrators`.
/// - `S:(ML;;NW;;;HI)`: High Mandatory Integrity Level (No-Write-Up), so non-elevated split-token
///   administrators (Medium Integrity) and standard users are blocked in the Windows kernel at `CreateFile`.
pub const ADMIN_IPC_PIPE_SDDL: &str =
    "D:P(D;;GA;;;NU)(D;;GA;;;AN)(A;;GA;;;SY)(A;;GRGW;;;BA)S:(ML;;NW;;;HI)";

/// Derives the companion privileged admin pipe name for a given standard endpoint.
#[must_use]
pub fn admin_pipe_name_for(standard_endpoint: &str) -> String {
    if standard_endpoint.eq_ignore_ascii_case(DEFAULT_IPC_PIPE_NAME) {
        ADMIN_IPC_PIPE_NAME.to_string()
    } else {
        format!("{standard_endpoint}-admin")
    }
}

/// Strict protected DACL for sensitive directories (`quarantine/`, `updater/`)
/// when running elevated as `SYSTEM` or `Administrators`:
/// Only `SYSTEM` (`SY`) and `BUILTIN\Administrators` (`BA`) receive full
/// inherited access (`OICI;FA`); all other principals are stripped.
pub const RESTRICTED_DIR_SDDL_STRICT: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// Buffer size (64 KiB) used for inbound and outbound Named Pipe kernel buffers.
pub const IPC_PIPE_BUFFER_BYTES: u32 = 64 * 1024;

/// Maximum UTF-16 code units we will scan in a Win32-allocated SID/SDDL string.
const MAX_LOCAL_WIDE_CHARS: usize = 16 * 1024;

/// Well-known SIDs for non-interactive Windows service accounts.
const SYSTEM_SID: &str = "S-1-5-18";
const LOCAL_SERVICE_SID: &str = "S-1-5-19";
const NETWORK_SERVICE_SID: &str = "S-1-5-20";

/// Effective DACL scope applied by [`protect_restricted_directory`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectoryAclScope {
    /// Strict production service ACL: only `SYSTEM` and `Administrators`.
    SystemAndAdminsOnly,
    /// Non-elevated console/dev ACL: `SYSTEM`, `Administrators`, and the
    /// current user account SID (all `Users`, `Everyone`, `Authenticated Users`,
    /// and `NETWORK` ACEs are stripped).
    SystemAdminsAndCurrentUser,
}

/// RAII owner for a `LocalAlloc`-allocated Win32 `SECURITY_DESCRIPTOR`.
struct LocalSecurityDescriptor(PSECURITY_DESCRIPTOR);

impl LocalSecurityDescriptor {
    fn from_sddl(sddl: &str) -> Result<Self, S8Error> {
        let wide = WidePath::from_os_str(OsStr::new(sddl))?;
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `wide.as_ptr()` is a valid NUL-terminated UTF-16 string that
        // outlives this call. `&mut sd` is a writable pointer receiving a newly
        // `LocalAlloc`-allocated security descriptor, which we immediately wrap
        // in `LocalSecurityDescriptor` so `LocalFree` runs on drop.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(S8Error::Platform(format!(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(Self(sd))
    }

    fn as_security_attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }

    /// Borrows the DACL pointer contained inside this security descriptor.
    /// The returned pointer is valid only while `&self` lives.
    fn dacl_ptr(&self) -> Result<*const ACL, S8Error> {
        let mut present: i32 = 0;
        let mut defaulted: i32 = 0;
        let mut p_dacl: *mut ACL = ptr::null_mut();
        // SAFETY: `self.0` is a valid security descriptor owned by `self`. All
        // output pointers refer to stack locals alive for the duration of the
        // call. The returned `p_dacl` points inside `self.0` and does not need
        // separate deallocation.
        let ok =
            unsafe { GetSecurityDescriptorDacl(self.0, &mut present, &mut p_dacl, &mut defaulted) };
        if ok == 0 {
            return Err(S8Error::Platform(format!(
                "GetSecurityDescriptorDacl failed: {}",
                io::Error::last_os_error()
            )));
        }
        if present == 0 || p_dacl.is_null() {
            return Err(S8Error::Platform(
                "parsed security descriptor did not contain a valid DACL".to_string(),
            ));
        }
        Ok(p_dacl.cast_const())
    }
}

impl Drop for LocalSecurityDescriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by a Win32 security API via
            // `LocalAlloc` and is owned exclusively by `self`. It is freed
            // exactly once here.
            unsafe {
                LocalFree(self.0 as HLOCAL);
            }
            self.0 = ptr::null_mut();
        }
    }
}

/// RAII owner for a `LocalAlloc`-allocated NUL-terminated UTF-16 string.
struct LocalWideStr(*mut u16);

impl LocalWideStr {
    fn to_string_lossy(&self, explicit_len: Option<usize>) -> Result<String, S8Error> {
        if self.0.is_null() {
            return Err(S8Error::Platform(
                "Win32 returned a null wide string pointer".to_string(),
            ));
        }

        let slice = match explicit_len {
            Some(len) => {
                let bounded = len.min(MAX_LOCAL_WIDE_CHARS);
                // SAFETY: `self.0` is a valid `LocalAlloc` UTF-16 buffer of at
                // least `len` code units reported by the Win32 API and remains
                // alive until `self` is dropped.
                let raw = unsafe { std::slice::from_raw_parts(self.0, bounded) };
                // Trim trailing NUL if the API included it in `len`.
                let trimmed_len = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
                &raw[..trimmed_len]
            }
            None => {
                let mut len = 0usize;
                while len < MAX_LOCAL_WIDE_CHARS {
                    // SAFETY: `self.0` is a valid NUL-terminated UTF-16 string
                    // returned by Win32; we stop at the first NUL or at
                    // `MAX_LOCAL_WIDE_CHARS`.
                    let unit = unsafe { *self.0.add(len) };
                    if unit == 0 {
                        break;
                    }
                    len += 1;
                }
                // SAFETY: `len` code units starting at `self.0` were just
                // verified to precede the NUL terminator within the live buffer.
                unsafe { std::slice::from_raw_parts(self.0, len) }
            }
        };

        Ok(String::from_utf16_lossy(slice))
    }
}

impl Drop for LocalWideStr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `ConvertSidToStringSidW` or
            // `ConvertSecurityDescriptorToStringSecurityDescriptorW` via
            // `LocalAlloc` and is owned exclusively by `self`.
            unsafe {
                LocalFree(self.0 as HLOCAL);
            }
            self.0 = ptr::null_mut();
        }
    }
}

/// Validates that `pipe_name` is strictly a local Named Pipe path (`\\.\pipe\<name>`)
/// with no remote server host, interior NUL, or path traversal characters.
pub fn validate_local_pipe_name(pipe_name: &str) -> Result<(), S8Error> {
    const PREFIX: &str = r"\\.\pipe\";
    if pipe_name.len() <= PREFIX.len() {
        return Err(S8Error::Ipc(format!(
            "invalid local named pipe path (too short): '{pipe_name}'"
        )));
    }
    let Some(head) = pipe_name.get(..PREFIX.len()) else {
        return Err(S8Error::Ipc(format!(
            "invalid local named pipe path: '{pipe_name}'"
        )));
    };
    if !head.eq_ignore_ascii_case(PREFIX) {
        return Err(S8Error::Ipc(format!(
            "named pipe must start with '{PREFIX}' to prevent remote host access: '{pipe_name}'"
        )));
    }
    let tail = &pipe_name[PREFIX.len()..];
    if tail.is_empty()
        || tail.contains('\0')
        || tail.contains('\\')
        || tail.contains('/')
        || tail.contains("..")
    {
        return Err(S8Error::Ipc(format!(
            "invalid named pipe identifier: '{pipe_name}'"
        )));
    }
    Ok(())
}

/// Creates a hardened Windows Named Pipe server instance as an RAII [`OwnedHandle`].
///
/// Enforces:
/// - Local pipe prefix validation (`\\.\pipe\<name>`).
/// - `PIPE_REJECT_REMOTE_CLIENTS` (blocks all remote SMB/network clients in kernel mode).
/// - `FILE_FLAG_OVERLAPPED` (ready for async I/O) and `FILE_FLAG_FIRST_PIPE_INSTANCE`
///   when `first_instance == true` (blocks pre-startup pipe squatting).
/// - Custom protected DACL (`IPC_PIPE_SDDL`) explicitly denying `NETWORK` and
///   `ANONYMOUS` while granting `SY`/`BA` full control and `IU`/`AU` read/write.
pub fn create_secure_named_pipe_handle(
    pipe_name: &str,
    first_instance: bool,
) -> Result<OwnedHandle, S8Error> {
    create_named_pipe_handle_with_sddl(pipe_name, first_instance, IPC_PIPE_SDDL)
}

/// Creates a hardened High-Integrity Admin-only Windows Named Pipe handle
/// protected by [`ADMIN_IPC_PIPE_SDDL`] (`v1.11.0`, P3-10).
pub fn create_secure_admin_named_pipe_handle(
    pipe_name: &str,
    first_instance: bool,
) -> Result<OwnedHandle, S8Error> {
    create_named_pipe_handle_with_sddl(pipe_name, first_instance, ADMIN_IPC_PIPE_SDDL)
}

fn create_named_pipe_handle_with_sddl(
    pipe_name: &str,
    first_instance: bool,
    sddl: &str,
) -> Result<OwnedHandle, S8Error> {
    validate_local_pipe_name(pipe_name)?;
    let wide_name = WidePath::from_os_str(OsStr::new(pipe_name))?;
    let sd = LocalSecurityDescriptor::from_sddl(sddl)?;
    let sa = sd.as_security_attributes();

    let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first_instance {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    let pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;

    // SAFETY: `wide_name.as_ptr()` is a valid NUL-terminated UTF-16 string and
    // `sa` points to `sd`'s live `SECURITY_DESCRIPTOR` for the entire call.
    // Windows copies the descriptor into the kernel pipe object before returning.
    let raw = unsafe {
        CreateNamedPipeW(
            wide_name.as_ptr(),
            open_mode,
            pipe_mode,
            PIPE_UNLIMITED_INSTANCES,
            IPC_PIPE_BUFFER_BYTES,
            IPC_PIPE_BUFFER_BYTES,
            0,
            &sa,
        )
    };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        return Err(S8Error::Io(io::Error::last_os_error()));
    }

    // SAFETY: `raw` is a valid, freshly created Named Pipe handle owned
    // exclusively by us; transferring ownership to `OwnedHandle` guarantees
    // `CloseHandle` is called exactly once on drop.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw as RawHandle) })
}

/// Creates a hardened Tokio [`tokio::net::windows::named_pipe::NamedPipeServer`]
/// bound to `pipe_name` with [`IPC_PIPE_SDDL`] and `PIPE_REJECT_REMOTE_CLIENTS`.
///
/// Encapsulates Tokio's `unsafe` `create_with_security_attributes_raw` call
/// inside `s8guard-pal-win` so `s8guard-daemon` can maintain
/// `#![forbid(unsafe_code)]` (Red Line 1).
#[cfg(feature = "tokio-pipe")]
pub fn create_secure_named_pipe_server(
    pipe_name: &str,
    first_instance: bool,
) -> Result<tokio::net::windows::named_pipe::NamedPipeServer, S8Error> {
    create_named_pipe_server_with_sddl(pipe_name, first_instance, IPC_PIPE_SDDL)
}

/// Creates a hardened High-Integrity Admin-only Tokio `NamedPipeServer` bound to
/// `pipe_name` with [`ADMIN_IPC_PIPE_SDDL`] (`v1.11.0`, P3-10).
#[cfg(feature = "tokio-pipe")]
pub fn create_secure_admin_named_pipe_server(
    pipe_name: &str,
    first_instance: bool,
) -> Result<tokio::net::windows::named_pipe::NamedPipeServer, S8Error> {
    create_named_pipe_server_with_sddl(pipe_name, first_instance, ADMIN_IPC_PIPE_SDDL)
}

#[cfg(feature = "tokio-pipe")]
fn create_named_pipe_server_with_sddl(
    pipe_name: &str,
    first_instance: bool,
    sddl: &str,
) -> Result<tokio::net::windows::named_pipe::NamedPipeServer, S8Error> {
    use tokio::net::windows::named_pipe::{PipeMode, ServerOptions};

    validate_local_pipe_name(pipe_name)?;
    let sd = LocalSecurityDescriptor::from_sddl(sddl)?;
    let mut sa = sd.as_security_attributes();

    let mut opts = ServerOptions::new();
    opts.first_pipe_instance(first_instance)
        .reject_remote_clients(true)
        .in_buffer_size(IPC_PIPE_BUFFER_BYTES)
        .out_buffer_size(IPC_PIPE_BUFFER_BYTES)
        .pipe_mode(PipeMode::Byte);

    // SAFETY: `&mut sa` points to a properly initialized Win32
    // `SECURITY_ATTRIBUTES` struct whose `lpSecurityDescriptor` refers to `sd`,
    // which stays alive across the synchronous `CreateNamedPipeW` call inside
    // Tokio. `bInheritHandle` is 0 (non-inheritable). Windows copies the
    // descriptor into the kernel object prior to returning.
    let server = unsafe {
        opts.create_with_security_attributes_raw(
            pipe_name,
            (&mut sa as *mut SECURITY_ATTRIBUTES).cast(),
        )
    }?;
    Ok(server)
}

/// Returns the local process ID (PID) of the client currently connected to a
/// Named Pipe server handle (`GetNamedPipeClientProcessId`), for audit logging.
pub fn named_pipe_client_pid(handle: &impl AsRawHandle) -> Result<u32, S8Error> {
    let mut pid: u32 = 0;
    // SAFETY: `handle` is a live Named Pipe server handle borrowed for this
    // call, and `&mut pid` is a writable `u32` stack local.
    let ok = unsafe { GetNamedPipeClientProcessId(raw_handle(handle), &mut pid) };
    if ok == 0 {
        return Err(S8Error::Io(io::Error::last_os_error()));
    }
    Ok(pid)
}

/// Queries the live DACL of an open Win32 kernel or file object handle and
/// formats it as an SDDL string (useful for verification and audit diagnostics).
pub fn query_object_dacl_sddl(
    handle: &impl AsRawHandle,
    is_file_object: bool,
) -> Result<String, S8Error> {
    let obj_type = if is_file_object {
        SE_FILE_OBJECT
    } else {
        SE_KERNEL_OBJECT
    };
    let mut raw_sd: PSECURITY_DESCRIPTOR = ptr::null_mut();

    // SAFETY: `handle` is a live handle borrowed for the call. Only
    // `ppSecurityDescriptor` is requested (null output pointers are documented
    // as valid when ignored). On `ERROR_SUCCESS`, Windows allocates `raw_sd`
    // via `LocalAlloc`, which we immediately wrap in `LocalSecurityDescriptor`.
    let status = unsafe {
        GetSecurityInfo(
            raw_handle(handle),
            obj_type,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut raw_sd,
        )
    };
    if status != ERROR_SUCCESS || raw_sd.is_null() {
        return Err(S8Error::Io(io::Error::from_raw_os_error(status as i32)));
    }
    let sd = LocalSecurityDescriptor(raw_sd);

    let mut raw_str: *mut u16 = ptr::null_mut();
    let mut str_len: u32 = 0;
    // SAFETY: `sd.0` is a valid security descriptor owned by `sd`. On success,
    // `raw_str` is `LocalAlloc`-allocated and immediately wrapped in
    // `LocalWideStr` for guaranteed `LocalFree` on drop.
    let ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd.0,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut raw_str,
            &mut str_len,
        )
    };
    if ok == 0 || raw_str.is_null() {
        return Err(S8Error::Io(io::Error::last_os_error()));
    }
    let wide = LocalWideStr(raw_str);
    wide.to_string_lossy(Some(str_len as usize))
}

/// Applies a protected restricted DACL to an existing directory (such as the
/// quarantine vault or updater state directory) using a verified, non-reparse
/// directory handle (zero TOCTOU symlink/junction risk — Red Line 2).
///
/// - When the process is elevated (or running as `SYSTEM`), sets
///   `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)` — strictly `SYSTEM` and
///   `Administrators` only.
/// - When running as a non-elevated standard user (e.g., `--console` dev mode),
///   sets `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;<current_user_sid>)`
///   so `Users`, `Everyone`, `Authenticated Users`, and `NETWORK` are stripped
///   while the current user's console daemon retains access to its vault.
pub fn protect_restricted_directory(dir_path: &Path) -> Result<DirectoryAclScope, S8Error> {
    let abs = absolute_path(dir_path)?;
    ensure_no_reparse_components(&abs)?;

    let wide = WidePath::verbatim(&abs)?;
    let handle = create_file(
        &wide,
        WRITE_DAC | READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
    )
    .map_err(S8Error::Io)?;

    let info = handle_information(&handle)?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(S8Error::ReparsePointBlocked {
            path: dir_path.to_path_buf(),
        });
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err(S8Error::Platform(format!(
            "cannot apply restricted directory DACL to non-directory: {}",
            dir_path.display()
        )));
    }
    verify_handle_path(&handle, &abs, dir_path)?;

    let (sddl, scope) = build_restricted_dir_sddl()?;
    let sd = LocalSecurityDescriptor::from_sddl(&sddl)?;
    let p_dacl = sd.dacl_ptr()?;

    // SAFETY: `handle` is an open, verified, non-reparse directory handle with
    // `WRITE_DAC` access; `p_dacl` points to a valid `ACL` inside `sd` that
    // remains alive across the synchronous `SetSecurityInfo` call.
    let status = unsafe {
        SetSecurityInfo(
            raw_handle(&handle),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            p_dacl,
            ptr::null_mut(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(S8Error::Io(io::Error::from_raw_os_error(status as i32)));
    }

    Ok(scope)
}

fn open_current_process_token() -> Result<OwnedHandle, S8Error> {
    let mut raw_token: HANDLE = ptr::null_mut();
    // SAFETY: `GetCurrentProcess()` returns a pseudo-handle that never needs to
    // be closed. `OpenProcessToken` writes a real token handle to `raw_token`,
    // which we immediately wrap in `OwnedHandle`.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) };
    if ok == 0 || raw_token.is_null() {
        return Err(S8Error::Io(io::Error::last_os_error()));
    }
    // SAFETY: `raw_token` is a valid kernel handle freshly opened by
    // `OpenProcessToken` and owned exclusively by this function.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw_token as RawHandle) })
}

fn current_process_is_elevated(token: &OwnedHandle) -> Result<bool, S8Error> {
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut returned: u32 = 0;
    // SAFETY: `token` is a live handle with `TOKEN_QUERY`; `elevation` is a
    // properly aligned stack local whose exact byte size is passed.
    let ok = unsafe {
        GetTokenInformation(
            raw_handle(token),
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
    };
    if ok == 0 {
        return Err(S8Error::Io(io::Error::last_os_error()));
    }
    Ok(elevation.TokenIsElevated != 0)
}

fn current_process_user_sid(token: &OwnedHandle) -> Result<String, S8Error> {
    let mut needed: u32 = 0;
    // SAFETY: Probing required buffer size with null buffer and 0 length is
    // documented by `GetTokenInformation` and fails with
    // `ERROR_INSUFFICIENT_BUFFER` while writing the required byte count.
    let ok = unsafe {
        GetTokenInformation(
            raw_handle(token),
            TokenUser,
            ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    if ok == 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            return Err(S8Error::Io(err));
        }
    }
    if needed == 0 || (needed as usize) < size_of::<TOKEN_USER>() || needed > 64 * 1024 {
        return Err(S8Error::Platform(format!(
            "unexpected TokenUser buffer length: {needed}"
        )));
    }

    // Allocate as `Vec<u64>` to guarantee >= 8-byte alignment for `TOKEN_USER`.
    let words = (needed as usize).div_ceil(size_of::<u64>());
    let mut buf = vec![0u64; words];
    let buf_bytes = u32::try_from(buf.len() * size_of::<u64>())
        .map_err(|_| S8Error::Platform("TokenUser buffer overflow".to_string()))?;

    // SAFETY: `buf` is 8-byte aligned and at least `needed` bytes long; `token`
    // is a live handle with `TOKEN_QUERY`.
    let ok = unsafe {
        GetTokenInformation(
            raw_handle(token),
            TokenUser,
            buf.as_mut_ptr().cast(),
            buf_bytes,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(S8Error::Io(io::Error::last_os_error()));
    }

    // SAFETY: `GetTokenInformation(TokenUser)` succeeded and populated a valid
    // `TOKEN_USER` at the start of the 8-byte aligned buffer `buf`. The
    // embedded `User.Sid` points inside `buf`, which stays alive across
    // `ConvertSidToStringSidW`.
    let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    if sid.is_null() {
        return Err(S8Error::Platform(
            "TokenUser returned a null SID pointer".to_string(),
        ));
    }

    let mut raw_str: *mut u16 = ptr::null_mut();
    // SAFETY: `sid` points to a valid `SID` inside `buf`. On success, `raw_str`
    // is allocated via `LocalAlloc` and wrapped in `LocalWideStr` for RAII free.
    let ok = unsafe { ConvertSidToStringSidW(sid, &mut raw_str) };
    if ok == 0 || raw_str.is_null() {
        return Err(S8Error::Io(io::Error::last_os_error()));
    }
    let sid_str = LocalWideStr(raw_str).to_string_lossy(None)?;

    // Defense-in-depth: strictly validate SID format before interpolating into SDDL.
    if !is_valid_sid_string(&sid_str) {
        return Err(S8Error::Platform(format!(
            "unexpected SID format from token: '{sid_str}'"
        )));
    }
    Ok(sid_str)
}

fn is_valid_sid_string(sid: &str) -> bool {
    sid.starts_with("S-1-")
        && sid.len() <= 184
        && sid
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'-' || b == b'S')
}

/// Returns `true` when the current process runs in Windows Session 0 or under a
/// non-interactive system service account (`LocalSystem` `S-1-5-18`,
/// `LocalService` `S-1-5-19`, or `NetworkService` `S-1-5-20`) (`v1.10.2`, N-07 fix).
///
/// Fails **closed** (`true`) if the process token or session cannot be queried so
/// privileged service guards never fall open on missing environment variables.
#[must_use]
pub fn is_system_or_session_zero() -> bool {
    let Ok(token) = open_current_process_token() else {
        // Fail closed when token inspection fails.
        return true;
    };

    let mut session_id: u32 = u32::MAX;
    let mut returned: u32 = 0;
    // SAFETY: `token` is a live handle with `TOKEN_QUERY`; `session_id` is a
    // properly aligned 4-byte stack local matching `TokenSessionId`.
    let session_ok = unsafe {
        GetTokenInformation(
            raw_handle(&token),
            TokenSessionId,
            (&mut session_id as *mut u32).cast(),
            size_of::<u32>() as u32,
            &mut returned,
        )
    };
    if session_ok == 0 || session_id == 0 {
        return true;
    }

    match current_process_user_sid(&token) {
        Ok(sid) => matches!(
            sid.as_str(),
            SYSTEM_SID | LOCAL_SERVICE_SID | NETWORK_SERVICE_SID
        ),
        // Fail closed when SID lookup fails.
        Err(_) => true,
    }
}

/// RAII guard guaranteeing `RevertToSelf()` executes on every exit path after
/// `ImpersonateNamedPipeClient` succeeds (`v1.11.0`, R-05 / P3-10).
struct ImpersonationRevertGuard;

impl Drop for ImpersonationRevertGuard {
    fn drop(&mut self) {
        // SAFETY: Paired with a successful `ImpersonateNamedPipeClient` on the
        // current thread; immediately restores the server's original security context.
        unsafe {
            let _ = RevertToSelf();
        }
    }
}

/// Captures the connected Named Pipe client's impersonation token directly from
/// the kernel pipe object (`ImpersonateNamedPipeClient` → `OpenThreadToken` →
/// immediate `RevertToSelf`) (`v1.11.0`, closes R-05 PID-reuse race & enables P3-10).
///
/// Must be called after at least one byte has been read from the pipe (Windows
/// kernel requirement for `ImpersonateNamedPipeClient`).
pub fn capture_named_pipe_client_token(handle: &impl AsRawHandle) -> Result<OwnedHandle, S8Error> {
    // SAFETY: `handle` is a live Named Pipe server handle borrowed for this call.
    // Immediately wrapped in `ImpersonationRevertGuard` so `RevertToSelf` runs
    // unconditionally before returning.
    let ok = unsafe { ImpersonateNamedPipeClient(raw_handle(handle)) };
    if ok == 0 {
        return Err(S8Error::Io(io::Error::last_os_error()));
    }
    let _revert = ImpersonationRevertGuard;

    let mut raw_token: HANDLE = ptr::null_mut();
    // SAFETY: `GetCurrentThread()` returns a pseudo-handle; `OpenAsSelf = 1`
    // opens the impersonation token using the process's own security context.
    let tok_ok = unsafe {
        OpenThreadToken(
            GetCurrentThread(),
            TOKEN_QUERY | TOKEN_DUPLICATE,
            1,
            &mut raw_token,
        )
    };
    drop(_revert);
    if tok_ok == 0 || raw_token.is_null() {
        return Err(S8Error::Io(io::Error::last_os_error()));
    }
    // SAFETY: `raw_token` is a freshly opened, non-null impersonation token handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw_token as RawHandle) })
}

/// Returns `true` when `token` belongs to `NT AUTHORITY\SYSTEM` OR is a fully
/// UAC-elevated (`TokenElevationTypeFull`) member of `BUILTIN\Administrators`
/// (`S-1-5-32-544`) (`v1.11.0`, P3-10 defense-in-depth check).
///
/// Rejects standard users and non-elevated split-token UAC admins (`TokenElevationTypeLimited`).
pub fn token_is_elevated_admin(token: &OwnedHandle) -> Result<bool, S8Error> {
    if let Ok(sid) = current_process_user_sid(token) {
        if sid == SYSTEM_SID {
            return Ok(true);
        }
    }

    // 1. Verify full UAC elevation (`TokenElevationTypeFull`), rejecting filtered UAC tokens.
    let mut elev_type: i32 = 0;
    let mut returned: u32 = 0;
    // SAFETY: `token` is a live token handle with `TOKEN_QUERY`; `elev_type` is
    // a 4-byte aligned stack local receiving `TOKEN_ELEVATION_TYPE`.
    let elev_ok = unsafe {
        GetTokenInformation(
            raw_handle(token),
            TokenElevationType,
            (&mut elev_type as *mut i32).cast(),
            size_of::<i32>() as u32,
            &mut returned,
        )
    };
    if elev_ok == 0 {
        return Err(S8Error::Io(io::Error::last_os_error()));
    }
    if elev_type != TokenElevationTypeFull {
        return Ok(false);
    }

    // 2. Verify membership in `BUILTIN\Administrators` (`S-1-5-32-544`).
    let mut sid_buf = [0u64; (SECURITY_MAX_SID_SIZE as usize).div_ceil(size_of::<u64>())];
    let mut sid_size = u32::try_from(sid_buf.len() * size_of::<u64>()).unwrap_or(68);
    // SAFETY: `sid_buf` is 8-byte aligned and at least `SECURITY_MAX_SID_SIZE` bytes.
    let sid_ok = unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            ptr::null_mut(),
            sid_buf.as_mut_ptr().cast(),
            &mut sid_size,
        )
    };
    if sid_ok == 0 {
        return Err(S8Error::Io(io::Error::last_os_error()));
    }

    let mut is_member: i32 = 0;
    // SAFETY: `token` is an impersonation token (from `OpenThreadToken`) and
    // `sid_buf` contains a valid `BUILTIN\Administrators` SID created above.
    let mem_ok = unsafe {
        CheckTokenMembership(
            raw_handle(token),
            sid_buf.as_ptr().cast_mut().cast(),
            &mut is_member,
        )
    };
    if mem_ok == 0 {
        return Err(S8Error::Io(io::Error::last_os_error()));
    }
    Ok(is_member != 0)
}

/// Performs Win32 `AccessCheck(FILE_READ_DATA)` directly against an **already-opened**
/// [`std::fs::File`] handle using the client's captured impersonation token (`v1.11.0`,
/// closes R-05 PID-reuse race AND R-06 double-open TOCTOU in one step).
pub fn verify_token_can_read_handle(
    imp_token: &OwnedHandle,
    file: &std::fs::File,
) -> Result<(), S8Error> {
    let mut raw_sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `file` is an open handle with `GENERIC_READ` (which includes `READ_CONTROL`);
    // requesting Owner, Group, DACL, and Mandatory Integrity Label (`LABEL_SECURITY_INFORMATION`)
    // so `AccessCheck` also enforces `NO_READ_UP` integrity labels.
    let status = unsafe {
        GetSecurityInfo(
            raw_handle(file),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION
                | GROUP_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | LABEL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut raw_sd,
        )
    };
    if status != ERROR_SUCCESS || raw_sd.is_null() {
        return Err(S8Error::Io(io::Error::from_raw_os_error(status as i32)));
    }
    let sd = LocalSecurityDescriptor(raw_sd);

    let generic_mapping = GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ,
        GenericWrite: FILE_GENERIC_WRITE,
        GenericExecute: FILE_GENERIC_EXECUTE,
        GenericAll: FILE_ALL_ACCESS,
    };
    // SAFETY: `PRIVILEGE_SET` is a plain Win32 C struct of integers; zero-initialization is valid.
    let mut priv_set: PRIVILEGE_SET = unsafe { std::mem::zeroed() };
    let mut priv_set_len = u32::try_from(size_of::<PRIVILEGE_SET>()).unwrap_or(0);
    let mut granted_access: u32 = 0;
    let mut access_status: i32 = 0;

    // SAFETY: `sd.0` contains Owner, Group, DACL, and Mandatory Label; `imp_token` is a
    // captured impersonation token; all output pointers refer to valid stack locals.
    let ok = unsafe {
        AccessCheck(
            sd.0,
            raw_handle(imp_token),
            FILE_READ_DATA,
            &generic_mapping,
            &mut priv_set,
            &mut priv_set_len,
            &mut granted_access,
            &mut access_status,
        )
    };
    if ok == 0 {
        return Err(S8Error::Platform(format!(
            "檔案權限核對失敗：{}",
            io::Error::last_os_error()
        )));
    }
    if access_status == 0 {
        return Err(S8Error::Platform(
            "目前登入使用者無權讀取此檔案，已拒絕檢驗以防止跨權限資訊洩漏".to_string(),
        ));
    }
    Ok(())
}

/// Allowlisted machine-wide admin action tokens that may be passed to
/// `s8guard-ui.exe --admin-action <action>` via UAC `runas` (`v1.11.0`, P3-10).
#[must_use]
pub fn is_allowed_elevated_action(action: &str) -> bool {
    matches!(
        action,
        "reset_hosts" | "posture_smbv1" | "posture_firewall" | "posture_smartscreen"
    )
}

/// Launches the current executable (`s8guard-ui.exe`) as a one-shot UAC-elevated
/// helper (`ShellExecuteExW` with verb `"runas"` and `--admin-action <action>`),
/// waits up to 60 seconds for completion, and maps UAC cancellation cleanly
/// (`v1.11.0`, P3-10 — keeps main UI unprivileged and `#![forbid(unsafe_code)]`).
pub fn launch_elevated_self_action(action: &str) -> Result<(), S8Error> {
    if !is_allowed_elevated_action(action) {
        return Err(S8Error::InvalidConfig(format!(
            "不支援的特權管理動作：{action}"
        )));
    }
    let exe_path = std::env::current_exe().map_err(S8Error::Io)?;
    let verb = WidePath::from_os_str(OsStr::new("runas"))?;
    let file = WidePath::from_os_str(exe_path.as_os_str())?;
    let params_str = format!("--admin-action {action}");
    let params = WidePath::from_os_str(OsStr::new(&params_str))?;

    // SAFETY: `SHELLEXECUTEINFOW` is a plain Win32 C struct; zero-initialization is valid
    // before setting `cbSize` and pointer fields.
    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = u32::try_from(size_of::<SHELLEXECUTEINFOW>()).unwrap_or(0);
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = verb.as_ptr();
    sei.lpFile = file.as_ptr();
    sei.lpParameters = params.as_ptr();
    sei.nShow = 0; // SW_HIDE

    // SAFETY: All wide strings (`verb`, `file`, `params`) outlive the synchronous
    // `ShellExecuteExW` call, and `sei.cbSize` matches `size_of::<SHELLEXECUTEINFOW>()`.
    let ok = unsafe { ShellExecuteExW(&mut sei) };
    if ok == 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_CANCELLED as i32) {
            return Err(S8Error::Platform(
                "已取消系統管理員授權（UAC），未變更系統設定".to_string(),
            ));
        }
        return Err(S8Error::Platform(format!(
            "無法啟動系統管理員授權程式（UAC）：{err}"
        )));
    }
    if sei.hProcess.is_null() {
        return Err(S8Error::Platform(
            "UAC 提權行程未回傳有效 Handle".to_string(),
        ));
    }
    // SAFETY: `sei.hProcess` is a non-null process handle owned by us due to `SEE_MASK_NOCLOSEPROCESS`.
    let proc_handle = unsafe { OwnedHandle::from_raw_handle(sei.hProcess as RawHandle) };

    // SAFETY: Waiting up to 60 seconds on our owned elevated helper process handle.
    let wait = unsafe { WaitForSingleObject(raw_handle(&proc_handle), 60_000) };
    if wait != WAIT_OBJECT_0 {
        return Err(S8Error::Platform(
            "系統管理員修復動作執行逾時，請稍後重新體檢確認狀態".to_string(),
        ));
    }
    let mut exit_code: u32 = 1;
    // SAFETY: `proc_handle` has exited; reading its exit code into stack local `exit_code`.
    let code_ok = unsafe { GetExitCodeProcess(raw_handle(&proc_handle), &mut exit_code) };
    if code_ok == 0 {
        return Err(S8Error::Io(io::Error::last_os_error()));
    }
    if exit_code != 0 {
        return Err(S8Error::Platform(format!(
            "系統管理員修復執行失敗（結束碼 {exit_code}），請確認背景防護服務運作正常"
        )));
    }
    Ok(())
}

/// Verifies via Win32 `AccessCheck` that the local IPC client identified by
/// `client_pid` has `FILE_READ_DATA` permission on `path` (`v1.10.2`, N-04 fix).
///
/// Prevents a lower-privileged local user connecting directly to the privileged
/// daemon Named Pipe from using `InspectFileAuthenticity` as a SYSTEM hash oracle
/// against files their own token cannot read.
pub fn verify_pid_can_read_file(client_pid: u32, path: &Path) -> Result<(), S8Error> {
    if client_pid == 0 {
        return Err(S8Error::Platform(
            "無法驗證 IPC 呼叫端身分，已拒絕存取此檔案".to_string(),
        ));
    }
    // Same process (e.g. embedded tests or in-process calls) already holds its own token.
    // SAFETY: `GetCurrentProcessId` is a pure Win32 query.
    if client_pid == unsafe { GetCurrentProcessId() } {
        return Ok(());
    }

    // 1. Open caller process and duplicate its primary token into an impersonation token.
    // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` opens a read-only
    // handle to `client_pid`, immediately wrapped in `OwnedHandle`.
    let raw_proc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, client_pid) };
    if raw_proc.is_null() {
        return Err(S8Error::Platform(format!(
            "無法驗證呼叫端行程權限（PID {client_pid}）：{}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: `raw_proc` is a freshly opened, non-null Win32 process handle.
    let proc_handle = unsafe { OwnedHandle::from_raw_handle(raw_proc as RawHandle) };

    let mut raw_primary: HANDLE = ptr::null_mut();
    // SAFETY: `proc_handle` is a valid process handle; requesting `TOKEN_DUPLICATE | TOKEN_QUERY`.
    let ok = unsafe {
        OpenProcessToken(
            raw_handle(&proc_handle),
            TOKEN_DUPLICATE | TOKEN_QUERY,
            &mut raw_primary,
        )
    };
    if ok == 0 || raw_primary.is_null() {
        return Err(S8Error::Platform(format!(
            "無法讀取呼叫端存取權杖（PID {client_pid}）：{}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: `raw_primary` is a freshly opened, non-null token handle.
    let primary_token = unsafe { OwnedHandle::from_raw_handle(raw_primary as RawHandle) };

    let mut raw_imp: HANDLE = ptr::null_mut();
    // SAFETY: `DuplicateToken` creates a `SecurityImpersonation` token required by `AccessCheck`.
    let ok = unsafe {
        DuplicateToken(
            raw_handle(&primary_token),
            SecurityImpersonation,
            &mut raw_imp,
        )
    };
    if ok == 0 || raw_imp.is_null() {
        return Err(S8Error::Platform(format!(
            "無法複製呼叫端權杖以執行權限核對：{}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: `raw_imp` is a freshly duplicated, non-null impersonation token handle.
    let imp_token = unsafe { OwnedHandle::from_raw_handle(raw_imp as RawHandle) };

    // 2. Open the target file safely (no reparse point following) to read its security descriptor.
    let abs = absolute_path(path)?;
    ensure_no_reparse_components(&abs)?;
    let wide = WidePath::verbatim(&abs)?;
    let file_handle = create_file(
        &wide,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT,
    )
    .map_err(S8Error::Io)?;

    let info = handle_information(&file_handle)?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(S8Error::ReparsePointBlocked {
            path: path.to_path_buf(),
        });
    }
    verify_handle_path(&file_handle, &abs, path)?;

    let mut raw_sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `file_handle` has `READ_CONTROL`; `GetSecurityInfo` allocates `raw_sd` via
    // `LocalAlloc` which we immediately wrap in `LocalSecurityDescriptor`.
    let status = unsafe {
        GetSecurityInfo(
            raw_handle(&file_handle),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut raw_sd,
        )
    };
    if status != ERROR_SUCCESS || raw_sd.is_null() {
        return Err(S8Error::Io(io::Error::from_raw_os_error(status as i32)));
    }
    let sd = LocalSecurityDescriptor(raw_sd);

    // 3. Perform kernel-equivalent DACL evaluation for `FILE_READ_DATA`.
    let generic_mapping = GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ,
        GenericWrite: FILE_GENERIC_WRITE,
        GenericExecute: FILE_GENERIC_EXECUTE,
        GenericAll: FILE_ALL_ACCESS,
    };
    // SAFETY: `PRIVILEGE_SET` is a plain Win32 C struct of integers; zero-initialization is valid.
    let mut priv_set: PRIVILEGE_SET = unsafe { std::mem::zeroed() };
    let mut priv_set_len = u32::try_from(size_of::<PRIVILEGE_SET>()).unwrap_or(0);
    let mut granted_access: u32 = 0;
    let mut access_status: i32 = 0;

    // SAFETY: `sd.0` contains Owner, Group, and DACL; `imp_token` is a valid
    // `SecurityImpersonation` token; all output pointers point to valid stack locals.
    let ok = unsafe {
        AccessCheck(
            sd.0,
            raw_handle(&imp_token),
            FILE_READ_DATA,
            &generic_mapping,
            &mut priv_set,
            &mut priv_set_len,
            &mut granted_access,
            &mut access_status,
        )
    };
    if ok == 0 {
        return Err(S8Error::Platform(format!(
            "檔案權限核對失敗：{}",
            io::Error::last_os_error()
        )));
    }
    if access_status == 0 {
        return Err(S8Error::Platform(
            "目前登入使用者無權讀取此檔案，已拒絕檢驗以防止跨權限資訊洩漏".to_string(),
        ));
    }
    Ok(())
}

fn build_restricted_dir_sddl() -> Result<(String, DirectoryAclScope), S8Error> {
    let token = open_current_process_token()?;
    let user_sid = current_process_user_sid(&token)?;
    let elevated = current_process_is_elevated(&token)?;

    if elevated || user_sid == SYSTEM_SID {
        Ok((
            RESTRICTED_DIR_SDDL_STRICT.to_string(),
            DirectoryAclScope::SystemAndAdminsOnly,
        ))
    } else {
        Ok((
            format!("{RESTRICTED_DIR_SDDL_STRICT}(A;OICI;FA;;;{user_sid})"),
            DirectoryAclScope::SystemAdminsAndCurrentUser,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_pipe_name_validation_blocks_remote_and_malformed_paths() {
        assert!(validate_local_pipe_name(DEFAULT_IPC_PIPE_NAME).is_ok());
        assert!(validate_local_pipe_name(r"\\.\PIPE\s8guard-test-123").is_ok());
        assert!(validate_local_pipe_name(r"\\evil-host\pipe\s8guard-ipc-v1").is_err());
        assert!(validate_local_pipe_name(r"\\.\pipe\").is_err());
        assert!(validate_local_pipe_name(r"\\.\pipe\sub\bad").is_err());
        assert!(validate_local_pipe_name(r"\\.\pipe\..\bad").is_err());
        assert!(validate_local_pipe_name("s8guard-ipc-v1").is_err());
    }

    #[test]
    fn sid_string_validation_is_strict() {
        assert!(is_valid_sid_string("S-1-5-18"));
        assert!(is_valid_sid_string(
            "S-1-5-21-3623811015-3361044348-30300820-1013"
        ));
        assert!(!is_valid_sid_string("S-1-5-18)(A;;GA;;;WD"));
        assert!(!is_valid_sid_string(""));
    }

    #[test]
    fn ipc_and_restricted_dir_sddls_parse_cleanly() {
        let pipe_sd = LocalSecurityDescriptor::from_sddl(IPC_PIPE_SDDL).expect("pipe SDDL");
        assert!(pipe_sd.dacl_ptr().is_ok());

        let dir_sd =
            LocalSecurityDescriptor::from_sddl(RESTRICTED_DIR_SDDL_STRICT).expect("dir SDDL");
        assert!(dir_sd.dacl_ptr().is_ok());

        let admin_sd =
            LocalSecurityDescriptor::from_sddl(ADMIN_IPC_PIPE_SDDL).expect("admin pipe SDDL");
        assert!(admin_sd.dacl_ptr().is_ok());
    }

    #[test]
    fn admin_pipe_name_and_action_allowlist_are_strict() {
        assert_eq!(
            admin_pipe_name_for(DEFAULT_IPC_PIPE_NAME),
            ADMIN_IPC_PIPE_NAME
        );
        assert_eq!(
            admin_pipe_name_for(r"\\.\pipe\s8guard-test-123"),
            r"\\.\pipe\s8guard-test-123-admin"
        );
        assert!(is_allowed_elevated_action("reset_hosts"));
        assert!(is_allowed_elevated_action("posture_smbv1"));
        assert!(is_allowed_elevated_action("posture_firewall"));
        assert!(is_allowed_elevated_action("posture_smartscreen"));
        assert!(!is_allowed_elevated_action("explorer_extensions"));
        assert!(!is_allowed_elevated_action("reset_hosts & calc.exe"));
    }

    #[test]
    fn verify_token_can_read_handle_accepts_own_readable_temp_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("sample.txt");
        std::fs::write(&path, b"hello").expect("write");
        let file = std::fs::File::open(&path).expect("open");

        let mut raw_primary: HANDLE = ptr::null_mut();
        // SAFETY: opening current process token with `TOKEN_DUPLICATE | TOKEN_QUERY` in test.
        let ok_open = unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_DUPLICATE | TOKEN_QUERY,
                &mut raw_primary,
            )
        };
        assert_ne!(ok_open, 0);
        // SAFETY: freshly opened token handle.
        let primary = unsafe { OwnedHandle::from_raw_handle(raw_primary as RawHandle) };

        let mut raw_imp: HANDLE = ptr::null_mut();
        // SAFETY: duplicating current process token to `SecurityImpersonation` in test.
        let ok =
            unsafe { DuplicateToken(raw_handle(&primary), SecurityImpersonation, &mut raw_imp) };
        assert_ne!(ok, 0);
        // SAFETY: freshly duplicated token handle.
        let imp = unsafe { OwnedHandle::from_raw_handle(raw_imp as RawHandle) };
        verify_token_can_read_handle(&imp, &file)
            .expect("own readable file should pass AccessCheck");
    }
}
