// SPDX-License-Identifier: MPL-2.0

//! Windows 10/11 implementation of the Studio0808 Guard platform security
//! abstraction layer ([`s8guard_pal::PlatformSecurity`]).
//!
//! This crate is the only place in the workspace that is allowed to call
//! Win32 APIs through `unsafe` FFI (red line 1). Every `unsafe` block carries
//! a `// SAFETY:` justification, enforced at build time by
//! `clippy::undocumented_unsafe_blocks`, and every OS resource (file and
//! process `HANDLE`s, `HCATADMIN`, `HCATINFO`, `WINTRUST_DATA` state) is owned
//! by an RAII guard that releases it on every exit path.
//!
//! Security properties provided by [`WindowsPlatform`]:
//!
//! * **Anti-symlink / anti-junction (red line 2)**: files are always opened
//!   with `FILE_FLAG_OPEN_REPARSE_POINT`, reparse points are rejected through
//!   the opened handle, and the handle's final path
//!   (`GetFinalPathNameByHandleW`) must match the requested path. This
//!   defeats junction swaps of *ancestor* directories (TOCTOU) that a pure
//!   path check cannot see.
//! * **Handle-based deletion**: quarantine extraction reads and deletes the
//!   very same handle (`SetFileInformationByHandle` +
//!   `FileDispositionInfoEx`), so there is no check-then-delete-by-path gap.
//! * **Locked-file tolerance (red line 3)**: sharing / lock violations are
//!   returned as `S8Error::Io` carrying the raw Win32 code; use
//!   [`is_locked_error`] to map them to `ScanVerdict::SkippedLocked`.
//! * **Offline Authenticode**: `WinVerifyTrust` with cache-only URL
//!   retrieval (never blocks on CRL/OCSP downloads), embedded and catalog
//!   signatures, and Microsoft-root chain policy for OS vendor detection.
//! * **Safe process control**: PID 0, PID 4, the current process,
//!   Windows critical processes and the FC-09 hard protection list
//!   (system core, desktop shell, search indexer, Defender, Studio0808 Guard
//!   itself) are never suspended or terminated.
//! * **FC-09 real-time shields**: overlapped `ReadDirectoryChangesW`
//!   watchers ([`DirectoryWatcher`]), Restart Manager file-holder lookup
//!   ([`processes_using_files`]), PID-reuse-safe freezing
//!   ([`WindowsPlatform::suspend_process_verified`]) and shell known-folder
//!   resolution ([`known_folder_path`]).
//!
//! On non-Windows targets the crate compiles to an empty library so the
//! workspace stays buildable everywhere.

#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo)
)]

#[cfg(windows)]
pub mod acl_pipe;
#[cfg(windows)]
mod authenticode;
#[cfg(windows)]
pub mod cleaner;
#[cfg(windows)]
pub mod clipboard_guard;
#[cfg(windows)]
pub mod dir_watch;
#[cfg(windows)]
pub mod drives;
#[cfg(windows)]
mod fs_guard;
#[cfg(windows)]
pub mod hosts_audit;
#[cfg(windows)]
pub mod known_folders;
#[cfg(windows)]
pub mod mem_scan;
#[cfg(windows)]
pub mod net_audit;
#[cfg(windows)]
mod platform;
#[cfg(windows)]
pub mod posture;
#[cfg(windows)]
pub mod power;
#[cfg(windows)]
pub mod proc_audit;
#[cfg(windows)]
mod process;
#[cfg(windows)]
pub mod process_monitor;
#[cfg(windows)]
pub mod restart_manager;
#[cfg(all(windows, feature = "win-service"))]
pub mod service;
#[cfg(windows)]
pub mod startup;
#[cfg(windows)]
pub mod usb_rescue;
#[cfg(windows)]
mod win_util;

#[cfg(windows)]
pub use acl_pipe::{
    admin_pipe_name_for, capture_named_pipe_client_token, create_secure_admin_named_pipe_handle,
    create_secure_named_pipe_handle, is_allowed_elevated_action, is_system_or_session_zero,
    launch_elevated_self_action, named_pipe_client_pid, protect_restricted_directory,
    query_object_dacl_sddl, token_is_elevated_admin, validate_local_pipe_name,
    verify_pid_can_read_file, verify_token_can_read_handle, DirectoryAclScope,
    ADMIN_ELEVATION_REQUIRED_PREFIX, ADMIN_IPC_PIPE_NAME, ADMIN_IPC_PIPE_SDDL,
    DEFAULT_IPC_PIPE_NAME, IPC_PIPE_BUFFER_BYTES, IPC_PIPE_SDDL, RESTRICTED_DIR_SDDL_STRICT,
};
#[cfg(feature = "tokio-pipe")]
#[cfg(windows)]
pub use acl_pipe::{create_secure_admin_named_pipe_server, create_secure_named_pipe_server};
#[cfg(windows)]
pub use cleaner::{
    execute_safe_cleanup, is_forbidden_system_cleanup_root, scan_safe_cleanup_targets,
    RawCleanupCategory, RawSafeCleanupSummary,
};
#[cfg(windows)]
pub use clipboard_guard::{
    assess_clipboard_text, clear_windows_clipboard, clipboard_sequence_number,
    inspect_clipboard_for_threats, inspect_clipboard_outcome, ClipboardReadOutcome,
    RawClipboardThreat,
};
#[cfg(windows)]
pub use dir_watch::{DirChange, DirChangeKind, DirectoryWatcher, WatchBatch, WatchFilter};
#[cfg(windows)]
pub use drives::list_removable_drives;
#[cfg(windows)]
pub use hosts_audit::{
    audit_windows_hosts_and_dns, default_hosts_path, enumerate_windows_dns_servers,
    parse_and_assess_hosts, reset_windows_hosts_file, RawHostsAuditSummary, RawHostsEntry,
    DEFAULT_WINDOWS_HOSTS_CONTENT, MAX_HOSTS_ENTRIES,
};
#[cfg(windows)]
pub use known_folders::{known_folder_path, KnownFolder};
#[cfg(windows)]
pub use mem_scan::{scan_live_process_memory, MemoryRegionChunk, MemoryWalkStats};
#[cfg(windows)]
pub use net_audit::{
    assess_connection_risk, enumerate_outbound_tcp_connections, RawNetworkConnection,
    MAX_NETWORK_AUDIT_ITEMS,
};
#[cfg(windows)]
pub use platform::{is_locked_error, WindowsPlatform};
#[cfg(windows)]
pub use posture::{
    apply_posture_remediation, evaluate_explorer_extensions_check, evaluate_windows_posture_checks,
    fix_explorer_extensions_current_user, posture_grade,
};
#[cfg(windows)]
pub use power::{query_host_environment, HostEnvironmentState};
#[cfg(windows)]
pub use proc_audit::{
    audit_process_masquerading, detect_typosquat_target, RawProcessAuditSummary,
    RawProcessMasqueradeItem, MAX_PROCESS_AUDIT_FINDINGS,
};
#[cfg(windows)]
pub use process::{
    is_protected_process_name, is_self_product_image, query_process_identity, ProcessIdentity,
    PROTECTED_PROCESS_NAMES, TERMINATION_EXIT_CODE,
};
#[cfg(windows)]
pub use process_monitor::{
    detect_privilege_mode, query_process_command_line, query_process_user, MonitorPrivilegeMode,
    ObservedProcessSpawn, ProcessMonitor,
};
#[cfg(windows)]
pub use restart_manager::{
    processes_using_file, processes_using_files, FileLockingProcess, RmAppKind, MAX_RM_PROCESSES,
    MAX_RM_RESOURCES,
};
#[cfg(all(windows, feature = "win-service"))]
pub use service::{
    run_windows_service, ServiceLifecycleEvent, ServiceStatusReporter, DEFAULT_WINDOWS_SERVICE_NAME,
};
#[cfg(windows)]
pub use startup::{
    assess_startup_command_risk, enumerate_startup_entries, extract_executable_from_command,
    RawStartupEntry, MAX_STARTUP_ENTRIES,
};
#[cfg(windows)]
pub use usb_rescue::{
    rescue_removable_usb_drive, validate_removable_drive_root, RawUsbRescueReport,
};
