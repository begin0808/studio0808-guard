// SPDX-License-Identifier: MPL-2.0

//! Real-time directory change notifications (`ReadDirectoryChangesW`) for the
//! FC-09 hot-folder shield and ransomware canary shield.
//!
//! Design:
//! * The watched directory is opened **without following reparse points**
//!   (`FILE_FLAG_OPEN_REPARSE_POINT`), every ancestor is checked for
//!   junctions/symlinks and the handle's final path must equal the requested
//!   path (red line 2). A junctioned hot folder is refused rather than
//!   silently watching somewhere else.
//! * Notifications are read with **overlapped I/O** and a manual-reset event,
//!   so [`DirectoryWatcher::next_batch`] can wait with a timeout and the
//!   owning thread can observe a stop flag between waits.
//! * The kernel writes into the notification buffer and the `OVERLAPPED`
//!   asynchronously. Both live in stable heap allocations (`Box`) and are
//!   never released while a read is outstanding: [`Drop`] cancels the read
//!   (`CancelIoEx`) and waits for its completion; if completion cannot be
//!   confirmed the allocations are deliberately leaked instead of freed.
//! * The returned bytes are copied out of the kernel buffer and parsed in
//!   safe code with full bounds checking (`FILE_NOTIFY_INFORMATION` records).

use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{FromRawHandle, OwnedHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::ptr;
use std::time::Duration;

use s8guard_types::S8Error;
use windows_sys::Win32::Foundation::{
    ERROR_IO_INCOMPLETE, ERROR_NOTIFY_ENUM_DIR, ERROR_OPERATION_ABORTED, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{
    ReadDirectoryChangesW, FILE_ACTION_ADDED, FILE_ACTION_MODIFIED, FILE_ACTION_REMOVED,
    FILE_ACTION_RENAMED_NEW_NAME, FILE_ACTION_RENAMED_OLD_NAME, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_ATTRIBUTES,
    FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE,
    FILE_NOTIFY_CHANGE_SIZE, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

use crate::fs_guard::ensure_no_reparse_components;
use crate::win_util::{
    absolute_path, create_file, final_path, handle_information, normalize_for_compare, raw_handle,
    verify_handle_path, WidePath,
};

/// Size of the kernel notification buffer (64 KiB, the documented maximum
/// that also works for network shares). Stored as `u32` for the DWORD
/// alignment `ReadDirectoryChangesW` requires.
const NOTIFY_BUFFER_DWORDS: usize = 64 * 1024 / 4;

/// Fixed header of a `FILE_NOTIFY_INFORMATION` record:
/// `NextEntryOffset`, `Action`, `FileNameLength` (3 x u32).
const NOTIFY_HEADER_BYTES: usize = 12;

/// Hard cap on records parsed from a single completion (defends against a
/// malformed self-referencing `NextEntryOffset` chain).
const MAX_RECORDS_PER_BATCH: usize = 8192;

/// Which kinds of changes a [`DirectoryWatcher`] subscribes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WatchFilter {
    /// File create / delete / rename (`FILE_NOTIFY_CHANGE_FILE_NAME`).
    pub file_name: bool,
    /// Directory create / delete / rename (`FILE_NOTIFY_CHANGE_DIR_NAME`).
    pub dir_name: bool,
    /// Last-write timestamp changes (`FILE_NOTIFY_CHANGE_LAST_WRITE`).
    pub last_write: bool,
    /// File size changes (`FILE_NOTIFY_CHANGE_SIZE`).
    pub size: bool,
    /// Attribute changes (`FILE_NOTIFY_CHANGE_ATTRIBUTES`).
    pub attributes: bool,
}

impl WatchFilter {
    /// Content changes: names, last-write and size. Deliberately excludes
    /// last-access, so read-only scans by the shield itself never generate
    /// notifications (anti-feedback-loop rule).
    #[must_use]
    pub const fn content_changes() -> Self {
        Self {
            file_name: true,
            dir_name: false,
            last_write: true,
            size: true,
            attributes: false,
        }
    }

    fn to_mask(self) -> u32 {
        let mut mask = 0;
        if self.file_name {
            mask |= FILE_NOTIFY_CHANGE_FILE_NAME;
        }
        if self.dir_name {
            mask |= FILE_NOTIFY_CHANGE_DIR_NAME;
        }
        if self.last_write {
            mask |= FILE_NOTIFY_CHANGE_LAST_WRITE;
        }
        if self.size {
            mask |= FILE_NOTIFY_CHANGE_SIZE;
        }
        if self.attributes {
            mask |= FILE_NOTIFY_CHANGE_ATTRIBUTES;
        }
        mask
    }
}

impl Default for WatchFilter {
    fn default() -> Self {
        Self::content_changes()
    }
}

/// Kind of a single directory change notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DirChangeKind {
    /// `FILE_ACTION_ADDED`
    Added,
    /// `FILE_ACTION_REMOVED`
    Removed,
    /// `FILE_ACTION_MODIFIED` (data, size or timestamps)
    Modified,
    /// `FILE_ACTION_RENAMED_OLD_NAME` (the name before a rename)
    RenamedOld,
    /// `FILE_ACTION_RENAMED_NEW_NAME` (the name after a rename)
    RenamedNew,
    /// Any action code not known to this crate.
    Other(u32),
}

impl DirChangeKind {
    fn from_action(action: u32) -> Self {
        match action {
            FILE_ACTION_ADDED => Self::Added,
            FILE_ACTION_REMOVED => Self::Removed,
            FILE_ACTION_MODIFIED => Self::Modified,
            FILE_ACTION_RENAMED_OLD_NAME => Self::RenamedOld,
            FILE_ACTION_RENAMED_NEW_NAME => Self::RenamedNew,
            other => Self::Other(other),
        }
    }
}

/// One change reported by [`DirectoryWatcher`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirChange {
    /// What happened.
    pub kind: DirChangeKind,
    /// Absolute path of the affected entry (watch root + relative name).
    pub path: PathBuf,
}

/// Result of one [`DirectoryWatcher::next_batch`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchBatch {
    /// One or more changes, in the order the file system reported them.
    Changes(Vec<DirChange>),
    /// The kernel buffer overflowed and individual changes were lost; the
    /// caller should re-enumerate the directory if it needs completeness.
    Overflow,
    /// No change arrived within the timeout.
    Timeout,
}

/// Overlapped `ReadDirectoryChangesW` watcher for one directory tree.
pub struct DirectoryWatcher {
    root: PathBuf,
    recursive: bool,
    mask: u32,
    dir: OwnedHandle,
    event: OwnedHandle,
    /// Heap-pinned; written by the kernel while `pending`.
    overlapped: Option<Box<OVERLAPPED>>,
    /// Heap-pinned, DWORD aligned; written by the kernel while `pending`.
    buffer: Option<Box<[u32]>>,
    pending: bool,
}

// SAFETY: every field is either plain data or an owned kernel handle; Win32
// file and event handles may be used from any thread. The raw pointers inside
// `OVERLAPPED` (`hEvent`, union offsets) refer only to the event handle owned
// by this struct. Outstanding I/O does not depend on the issuing thread for
// memory safety: if that thread exits, Windows cancels the request and it
// completes with ERROR_OPERATION_ABORTED, which `next_batch` handles. The
// struct is never shared (`!Sync`), so only one thread touches it at a time.
unsafe impl Send for DirectoryWatcher {}

impl std::fmt::Debug for DirectoryWatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectoryWatcher")
            .field("root", &self.root)
            .field("recursive", &self.recursive)
            .field("pending", &self.pending)
            .finish_non_exhaustive()
    }
}

fn wide_units_to_path(units: &[u16]) -> PathBuf {
    PathBuf::from(OsString::from_wide(units))
}

fn create_manual_reset_event() -> Result<OwnedHandle, S8Error> {
    // SAFETY: null security attributes (default, non-inheritable) and a null
    // name (anonymous event) are documented as valid. The returned handle is
    // either null (checked below) or a new handle that nobody else owns.
    let raw = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    if raw.is_null() {
        return Err(S8Error::Io(io::Error::last_os_error()));
    }
    // SAFETY: `raw` is a valid, exclusively owned event handle just returned
    // by `CreateEventW`; `OwnedHandle` closes it exactly once on drop.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw as RawHandle) })
}

impl DirectoryWatcher {
    /// Opens `dir` for change notifications.
    ///
    /// # Errors
    /// * [`S8Error::ReparsePointBlocked`] if `dir` or an ancestor is a
    ///   junction, symlink or mount point.
    /// * [`S8Error::Platform`] if `dir` is not a directory.
    /// * [`S8Error::Io`] for any other open failure.
    pub fn open(dir: &Path, recursive: bool, filter: WatchFilter) -> Result<Self, S8Error> {
        let mask = filter.to_mask();
        if mask == 0 {
            return Err(S8Error::Platform(
                "directory watch filter must select at least one change kind".to_string(),
            ));
        }
        let abs = absolute_path(dir)?;
        ensure_no_reparse_components(&abs)?;

        let wide = WidePath::verbatim(&abs)?;
        let handle = create_file(
            &wide,
            FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OVERLAPPED,
        )?;

        let info = handle_information(&handle)?;
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(S8Error::ReparsePointBlocked {
                path: dir.to_path_buf(),
            });
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
            return Err(S8Error::Platform(format!(
                "watch target is not a directory: {}",
                dir.display()
            )));
        }
        verify_handle_path(&handle, &abs, dir)?;

        // Report events under the normalised long-name final path so callers
        // can compare against exclusion lists reliably (8.3 TEMP paths, case).
        let root = wide_units_to_path(&normalize_for_compare(&final_path(&handle)?));

        Ok(Self {
            root,
            recursive,
            mask,
            dir: handle,
            event: create_manual_reset_event()?,
            overlapped: Some(Box::new(OVERLAPPED::default())),
            buffer: Some(vec![0u32; NOTIFY_BUFFER_DWORDS].into_boxed_slice()),
            pending: false,
        })
    }

    /// The watched directory as a normalised, long-name absolute path.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Whether sub-directories are watched too.
    #[must_use]
    pub fn is_recursive(&self) -> bool {
        self.recursive
    }

    fn issue_read(&mut self) -> Result<(), S8Error> {
        let event = raw_handle(&self.event);
        let dir = raw_handle(&self.dir);
        let (Some(overlapped), Some(buffer)) = (self.overlapped.as_mut(), self.buffer.as_mut())
        else {
            return Err(S8Error::Platform(
                "directory watcher buffers are unavailable".to_string(),
            ));
        };
        **overlapped = OVERLAPPED::default();
        overlapped.hEvent = event;
        let len_bytes = u32::try_from(buffer.len() * 4).unwrap_or(u32::MAX);

        // SAFETY: `dir` is a live directory handle opened with
        // FILE_LIST_DIRECTORY | FILE_FLAG_OVERLAPPED. `buffer` is a DWORD
        // aligned heap allocation of exactly `len_bytes` bytes and
        // `overlapped` a zeroed heap OVERLAPPED whose `hEvent` is our live
        // manual-reset event; both stay allocated and unmoved until the
        // request completes (see `Drop`). `lpBytesReturned` may be null for
        // overlapped calls and no completion routine is used.
        let ok = unsafe {
            ReadDirectoryChangesW(
                dir,
                buffer.as_mut_ptr().cast(),
                len_bytes,
                i32::from(self.recursive),
                self.mask,
                ptr::null_mut(),
                &mut **overlapped,
                None,
            )
        };
        if ok == 0 {
            return Err(S8Error::Io(io::Error::last_os_error()));
        }
        self.pending = true;
        Ok(())
    }

    /// Waits up to `timeout` for the next batch of changes.
    ///
    /// The next kernel read is re-armed *before* the returned records are
    /// parsed, minimising the window in which changes could be missed.
    ///
    /// # Errors
    /// Returns [`S8Error::Io`] if the directory can no longer be watched
    /// (e.g. it was deleted) or a wait fails.
    pub fn next_batch(&mut self, timeout: Duration) -> Result<WatchBatch, S8Error> {
        if !self.pending {
            self.issue_read()?;
        }

        let wait_ms = u32::try_from(timeout.as_millis())
            .unwrap_or(u32::MAX - 1)
            .min(u32::MAX - 1);
        // SAFETY: `self.event` is a live event handle owned by `self`.
        let rc = unsafe { WaitForSingleObject(raw_handle(&self.event), wait_ms) };
        if rc == WAIT_TIMEOUT {
            return Ok(WatchBatch::Timeout);
        }
        if rc != WAIT_OBJECT_0 {
            return Err(S8Error::Io(io::Error::last_os_error()));
        }

        let Some(overlapped) = self.overlapped.as_ref() else {
            return Err(S8Error::Platform(
                "directory watcher buffers are unavailable".to_string(),
            ));
        };
        let mut transferred = 0u32;
        // SAFETY: `self.dir` is the handle the read was issued on and
        // `overlapped` is the very OVERLAPPED passed to it (still allocated);
        // `transferred` is a valid out-pointer. bWait = FALSE never blocks.
        let ok = unsafe {
            GetOverlappedResult(raw_handle(&self.dir), &**overlapped, &mut transferred, 0)
        };
        if ok == 0 {
            let err = io::Error::last_os_error();
            let code = err.raw_os_error().and_then(|c| u32::try_from(c).ok());
            if code == Some(ERROR_IO_INCOMPLETE) {
                // Spurious wake-up: the request is still outstanding.
                return Ok(WatchBatch::Timeout);
            }
            self.pending = false;
            return match code {
                // Cancelled (e.g. the issuing thread exited); re-armed next call.
                Some(ERROR_OPERATION_ABORTED) => Ok(WatchBatch::Timeout),
                Some(ERROR_NOTIFY_ENUM_DIR) => Ok(WatchBatch::Overflow),
                _ => Err(S8Error::Io(err)),
            };
        }
        self.pending = false;

        if transferred == 0 {
            // Success with zero bytes: too many changes for the buffer.
            self.issue_read()?;
            return Ok(WatchBatch::Overflow);
        }

        let bytes = self.copy_out(transferred as usize);
        // Re-arm immediately so changes arriving while we parse are queued.
        self.issue_read()?;
        Ok(WatchBatch::Changes(parse_notify_records(
            &self.root, &bytes,
        )))
    }

    /// Copies the first `len` bytes of the (completed) kernel buffer.
    fn copy_out(&self, len: usize) -> Vec<u8> {
        let Some(buffer) = self.buffer.as_ref() else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(len);
        for word in buffer.iter() {
            if out.len() >= len {
                break;
            }
            out.extend_from_slice(&word.to_ne_bytes());
        }
        out.truncate(len);
        out
    }
}

impl Drop for DirectoryWatcher {
    fn drop(&mut self) {
        if !self.pending {
            return;
        }
        let Some(overlapped) = self.overlapped.as_ref() else {
            return;
        };
        let dir = raw_handle(&self.dir);
        // SAFETY: `dir` is live and `overlapped` is the OVERLAPPED of the
        // outstanding request on it. Failure (e.g. ERROR_NOT_FOUND because it
        // already completed) is fine: we wait for completion below either way.
        unsafe {
            CancelIoEx(dir, &**overlapped);
        }
        let mut transferred = 0u32;
        // SAFETY: same handle/OVERLAPPED pair; bWait = TRUE blocks on the
        // request's own event until the kernel has finished with the buffers.
        let completed =
            unsafe { GetOverlappedResult(dir, &**overlapped, &mut transferred, 1) } != 0 || {
                let code = io::Error::last_os_error()
                    .raw_os_error()
                    .and_then(|c| u32::try_from(c).ok());
                // A cancelled or failed request has completed as well.
                code != Some(ERROR_IO_INCOMPLETE)
            };
        if !completed {
            // Never free memory the kernel may still write to: leak instead.
            if let Some(o) = self.overlapped.take() {
                Box::leak(o);
            }
            if let Some(b) = self.buffer.take() {
                Box::leak(b);
            }
        }
        self.pending = false;
    }
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_ne_bytes(arr))
}

/// Parses a `FILE_NOTIFY_INFORMATION` chain with strict bounds checking.
pub(crate) fn parse_notify_records(root: &Path, bytes: &[u8]) -> Vec<DirChange> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    for _ in 0..MAX_RECORDS_PER_BATCH {
        let (Some(next), Some(action), Some(name_len)) = (
            read_u32(bytes, offset),
            read_u32(bytes, offset + 4),
            read_u32(bytes, offset + 8),
        ) else {
            break;
        };
        let name_start = offset + NOTIFY_HEADER_BYTES;
        let Some(name_end) = name_start.checked_add(name_len as usize) else {
            break;
        };
        let Some(name_bytes) = bytes.get(name_start..name_end) else {
            break;
        };
        let units: Vec<u16> = name_bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_ne_bytes(*pair))
            .collect();
        if !units.is_empty() {
            out.push(DirChange {
                kind: DirChangeKind::from_action(action),
                path: root.join(wide_units_to_path(&units)),
            });
        }
        if next == 0 || (next as usize) < NOTIFY_HEADER_BYTES {
            break;
        }
        let Some(next_offset) = offset.checked_add(next as usize) else {
            break;
        };
        offset = next_offset;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(next: u32, action: u32, name: &str) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let mut v = Vec::new();
        v.extend_from_slice(&next.to_ne_bytes());
        v.extend_from_slice(&action.to_ne_bytes());
        v.extend_from_slice(&((units.len() * 2) as u32).to_ne_bytes());
        for u in units {
            v.extend_from_slice(&u.to_ne_bytes());
        }
        v
    }

    #[test]
    fn parses_chained_records() {
        let mut first = record(0, FILE_ACTION_RENAMED_OLD_NAME, "a.txt");
        // Pad to DWORD alignment as the kernel does.
        while !first.len().is_multiple_of(4) {
            first.push(0);
        }
        let next = first.len() as u32;
        first[0..4].copy_from_slice(&next.to_ne_bytes());
        let second = record(0, FILE_ACTION_RENAMED_NEW_NAME, "sub\\b.locked");
        let mut buf = first;
        buf.extend_from_slice(&second);

        let root = Path::new(r"C:\watch");
        let changes = parse_notify_records(root, &buf);
        assert_eq!(
            changes,
            vec![
                DirChange {
                    kind: DirChangeKind::RenamedOld,
                    path: PathBuf::from(r"C:\watch\a.txt"),
                },
                DirChange {
                    kind: DirChangeKind::RenamedNew,
                    path: PathBuf::from(r"C:\watch\sub\b.locked"),
                },
            ]
        );
    }

    #[test]
    fn truncated_or_malicious_buffers_never_panic() {
        let root = Path::new(r"C:\watch");
        assert!(parse_notify_records(root, &[]).is_empty());
        assert!(parse_notify_records(root, &[1, 2, 3]).is_empty());

        // Name length pointing past the end of the buffer.
        let mut bad = record(0, FILE_ACTION_ADDED, "x");
        bad[8..12].copy_from_slice(&4096u32.to_ne_bytes());
        assert!(parse_notify_records(root, &bad).is_empty());

        // Self-referencing NextEntryOffset smaller than a header stops.
        let mut looped = record(0, FILE_ACTION_ADDED, "y");
        looped[0..4].copy_from_slice(&4u32.to_ne_bytes());
        assert_eq!(parse_notify_records(root, &looped).len(), 1);
    }

    #[test]
    fn filter_masks() {
        let content = WatchFilter::content_changes().to_mask();
        assert_eq!(
            content,
            FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE
        );
        let empty = WatchFilter {
            file_name: false,
            dir_name: false,
            last_write: false,
            size: false,
            attributes: false,
        };
        assert!(DirectoryWatcher::open(Path::new(r"C:\"), false, empty).is_err());
    }
}
