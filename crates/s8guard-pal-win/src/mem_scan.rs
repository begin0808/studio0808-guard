// SPDX-License-Identifier: MPL-2.0

//! Read-only live process memory enumerator for fileless malware detection (`v1.7.0`).
//!
//! Uses strictly read-only Win32 APIs (`CreateToolhelp32Snapshot`, `OpenProcess` with
//! `PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ`, `VirtualQueryEx`, and
//! `ReadProcessMemory`) without requiring kernel drivers or modifying target processes.
//!
//! Safety & performance invariants:
//! - Never scans PID 0, PID 4 (`System`), our own process, Studio0808 Guard sidecars,
//!   or hard-protected Windows core processes (zero self-detection false positives).
//! - Inspects only committed `MEM_PRIVATE` executable/RWX regions (the primary home
//!   of reflective DLL loaders, unpacked shellcode, and Cobalt Strike/Meterpreter beacons).
//! - Strict hard ceilings on chunk size (4 MiB), per-process scanned bytes (16 MiB),
//!   scanned processes (128), and total scanned bytes per pass (256 MiB).

use std::ffi::OsString;
use std::mem::size_of;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Memory::{
    VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_PRIVATE, PAGE_EXECUTE,
    PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
};

use crate::process::{is_protected_process_name, is_self_product_image, query_process_identity};

/// Maximum bytes read from a single memory region in one chunk (4 MiB).
pub const MAX_REGION_CHUNK_BYTES: usize = 4 * 1024 * 1024;
/// Maximum cumulative bytes scanned per process (16 MiB).
pub const MAX_PER_PROCESS_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum processes scanned in a single pass.
pub const MAX_SCANNED_PROCESSES: u32 = 128;
/// Maximum cumulative bytes scanned across all processes in one pass (256 MiB).
pub const MAX_TOTAL_SCAN_BYTES: u64 = 256 * 1024 * 1024;

/// A single readable private executable memory chunk extracted from a live process.
#[derive(Debug)]
pub struct MemoryRegionChunk<'a> {
    pub pid: u32,
    pub process_name: &'a str,
    pub image_path: Option<&'a PathBuf>,
    pub region_base: u64,
    pub bytes: &'a [u8],
}

/// Statistics returned by [`scan_live_process_memory`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemoryWalkStats {
    pub scanned_processes: u32,
    pub skipped_processes: u32,
    pub scanned_regions: u32,
    pub scanned_bytes: u64,
}

struct OwnedWinHandle(HANDLE);

impl Drop for OwnedWinHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `self.0` is an owned Win32 HANDLE opened by this module.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// Walks running user-space processes and feeds committed `MEM_PRIVATE` executable
/// regions into `on_chunk`. Returning `false` from `on_chunk` stops scanning the
/// current process immediately and advances to the next process.
pub fn scan_live_process_memory<F>(mut on_chunk: F) -> MemoryWalkStats
where
    F: FnMut(&MemoryRegionChunk<'_>) -> bool,
{
    let mut stats = MemoryWalkStats::default();
    let self_pid = std::process::id();

    // SAFETY: `TH32CS_SNAPPROCESS` with PID 0 takes a read-only snapshot of running processes.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return stats;
    }
    let _snap_guard = OwnedWinHandle(snap);

    let mut entry: PROCESSENTRY32W =
        // SAFETY: `PROCESSENTRY32W` is a plain C POD struct.
        unsafe { std::mem::zeroed() };
    entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;

    // SAFETY: `snap` is a valid snapshot handle and `entry.dwSize` is initialized.
    let mut ok = unsafe { Process32FirstW(snap, &mut entry) };
    let mut read_buf: Vec<u8> = Vec::new();

    while ok != 0 {
        if stats.scanned_processes >= MAX_SCANNED_PROCESSES
            || stats.scanned_bytes >= MAX_TOTAL_SCAN_BYTES
        {
            break;
        }

        let pid = entry.th32ProcessID;
        let nul_pos = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let proc_name = entry
            .szExeFile
            .get(..nul_pos)
            .map(|s| OsString::from_wide(s).to_string_lossy().into_owned())
            .unwrap_or_default();

        if should_skip_process(pid, self_pid, &proc_name) {
            stats.skipped_processes = stats.skipped_processes.saturating_add(1);
        } else {
            let image_path = query_process_identity(pid).ok().map(|id| id.image_path);
            if image_path.as_deref().is_some_and(is_self_product_image) {
                stats.skipped_processes = stats.skipped_processes.saturating_add(1);
            } else if scan_single_process(
                pid,
                &proc_name,
                image_path.as_ref(),
                &mut read_buf,
                &mut stats,
                &mut on_chunk,
            ) {
                stats.scanned_processes = stats.scanned_processes.saturating_add(1);
            } else {
                stats.skipped_processes = stats.skipped_processes.saturating_add(1);
            }
        }

        // SAFETY: `snap` is valid and `entry` has `dwSize` set.
        ok = unsafe { Process32NextW(snap, &mut entry) };
    }

    stats
}

fn should_skip_process(pid: u32, self_pid: u32, proc_name: &str) -> bool {
    if pid == 0 || pid == 4 || pid == self_pid {
        return true;
    }
    let lower = proc_name.to_ascii_lowercase();
    is_protected_process_name(&lower)
        || lower.starts_with("s8guard")
        || lower == "registry"
        || lower == "memory compression"
        || lower == "system"
        || lower == "idle"
}

fn is_target_executable_region(mbi: &MEMORY_BASIC_INFORMATION) -> bool {
    if mbi.State != MEM_COMMIT || mbi.Type != MEM_PRIVATE {
        return false;
    }
    let prot = mbi.Protect;
    if (prot & PAGE_GUARD) != 0 || (prot & PAGE_NOACCESS) != 0 {
        return false;
    }
    matches!(
        prot & 0xFF,
        PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
    )
}

fn scan_single_process<F>(
    pid: u32,
    proc_name: &str,
    image_path: Option<&PathBuf>,
    read_buf: &mut Vec<u8>,
    stats: &mut MemoryWalkStats,
    on_chunk: &mut F,
) -> bool
where
    F: FnMut(&MemoryRegionChunk<'_>) -> bool,
{
    // SAFETY: Read-only OpenProcess for memory inspection; closed by `OwnedWinHandle`.
    let handle =
        unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, pid) };
    if handle.is_null() {
        return false;
    }
    let _proc_guard = OwnedWinHandle(handle);

    let mut addr: usize = 0;
    let mut proc_bytes: u64 = 0;
    let mut mbi: MEMORY_BASIC_INFORMATION =
        // SAFETY: `MEMORY_BASIC_INFORMATION` is a plain C POD struct.
        unsafe { std::mem::zeroed() };
    let mbi_size = size_of::<MEMORY_BASIC_INFORMATION>();

    loop {
        if proc_bytes >= MAX_PER_PROCESS_BYTES || stats.scanned_bytes >= MAX_TOTAL_SCAN_BYTES {
            break;
        }
        // SAFETY: `handle` is an open process handle and `mbi` has exact size `mbi_size`.
        let queried = unsafe { VirtualQueryEx(handle, addr as *const _, &mut mbi, mbi_size) };
        if queried == 0 {
            break;
        }

        let region_base = mbi.BaseAddress as usize;
        let region_size = mbi.RegionSize;
        if region_size == 0 {
            break;
        }

        if is_target_executable_region(&mbi) {
            let remaining_proc = (MAX_PER_PROCESS_BYTES - proc_bytes) as usize;
            let remaining_total = (MAX_TOTAL_SCAN_BYTES - stats.scanned_bytes) as usize;
            let to_read = region_size
                .min(MAX_REGION_CHUNK_BYTES)
                .min(remaining_proc)
                .min(remaining_total);

            if to_read >= 64 {
                read_buf.resize(to_read, 0);
                let mut actually_read: usize = 0;
                // SAFETY: `handle` has `PROCESS_VM_READ`, `read_buf` has length `to_read`.
                let ok = unsafe {
                    ReadProcessMemory(
                        handle,
                        mbi.BaseAddress,
                        read_buf.as_mut_ptr().cast(),
                        to_read,
                        &mut actually_read,
                    )
                };
                if ok != 0 && actually_read > 0 {
                    let read_u64 = actually_read as u64;
                    proc_bytes = proc_bytes.saturating_add(read_u64);
                    stats.scanned_bytes = stats.scanned_bytes.saturating_add(read_u64);
                    stats.scanned_regions = stats.scanned_regions.saturating_add(1);
                    if let Some(slice) = read_buf.get(..actually_read) {
                        let chunk = MemoryRegionChunk {
                            pid,
                            process_name: proc_name,
                            image_path,
                            region_base: region_base as u64,
                            bytes: slice,
                        };
                        if !on_chunk(&chunk) {
                            break;
                        }
                    }
                }
            }
        }

        let Some(next_addr) = region_base.checked_add(region_size) else {
            break;
        };
        if next_addr <= addr {
            break;
        }
        addr = next_addr;
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_and_self_processes_are_always_skipped() {
        let self_pid = std::process::id();
        assert!(should_skip_process(0, self_pid, "Idle"));
        assert!(should_skip_process(4, self_pid, "System"));
        assert!(should_skip_process(self_pid, self_pid, "test.exe"));
        assert!(should_skip_process(1234, self_pid, "s8guard-daemon.exe"));
        assert!(should_skip_process(1235, self_pid, "lsass.exe"));
        assert!(!should_skip_process(9999, self_pid, "notepad.exe"));
    }

    #[test]
    fn region_filter_targets_only_committed_private_executable_pages() {
        let mut mbi: MEMORY_BASIC_INFORMATION =
            // SAFETY: POD zero init for unit test.
            unsafe { std::mem::zeroed() };
        mbi.State = MEM_COMMIT;
        mbi.Type = MEM_PRIVATE;
        mbi.Protect = PAGE_EXECUTE_READWRITE;
        assert!(is_target_executable_region(&mbi));

        mbi.Protect = PAGE_EXECUTE_READWRITE | PAGE_GUARD;
        assert!(!is_target_executable_region(&mbi));

        mbi.Protect = PAGE_NOACCESS;
        assert!(!is_target_executable_region(&mbi));
    }
}
