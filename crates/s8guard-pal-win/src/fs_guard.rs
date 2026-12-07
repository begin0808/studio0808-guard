// SPDX-License-Identifier: MPL-2.0

//! Anti-symlink / anti-junction file operations (red line 2).
//!
//! Defence in depth, applied to every privileged file operation:
//!
//! 1. **Ancestor walk** (write/delete/restore paths): every existing component
//!    of the path is checked with `GetFileAttributesW` (which never follows a
//!    terminal reparse point) and rejected if it carries
//!    `FILE_ATTRIBUTE_REPARSE_POINT`.
//! 2. **No-follow open**: targets are opened with
//!    `FILE_FLAG_OPEN_REPARSE_POINT`, so a terminal symlink/junction is opened
//!    *as itself* and then rejected through its handle attributes.
//! 3. **Final-path pinning (anti-TOCTOU)**: after opening, the handle's
//!    reparse-resolved path (`GetFinalPathNameByHandleW`) must equal the
//!    requested path. An attacker who swaps an ancestor directory for a
//!    junction to `C:\Windows\System32` between steps 1 and 2 is caught here.
//! 4. **Handle-only mutation**: deletion uses `SetFileInformationByHandle` on
//!    the already verified handle; restore holds a no-`FILE_SHARE_DELETE`
//!    handle on the parent directory (so the directory cannot be renamed or
//!    replaced) and verifies the newly created file before writing to it,
//!    rolling the creation back on any failure.

use std::fs::File;
use std::io::{self, Read, Write};
use std::mem::size_of;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::path::{Component, Path, PathBuf};

use s8guard_pal::AlternateDataStream;
use s8guard_types::S8Error;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_CANT_ACCESS_FILE, ERROR_CANT_RESOLVE_FILENAME, ERROR_HANDLE_EOF,
    ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_LOCK_VIOLATION, ERROR_NOT_SUPPORTED,
    ERROR_SHARING_VIOLATION, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    FileBasicInfo, FileDispositionInfo, FileDispositionInfoEx, FindClose, FindFirstStreamW,
    FindNextStreamW, FindStreamInfoStandard, SetFileInformationByHandle, CREATE_NEW, DELETE,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO, FILE_DISPOSITION_FLAG_DELETE,
    FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_SEQUENTIAL_SCAN, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, OPEN_EXISTING,
    WIN32_FIND_STREAM_DATA,
};

use crate::win_util::{
    absolute_path, create_file, file_attributes, final_path, handle_information,
    normalize_for_compare, raw_handle, verify_handle_path, WidePath,
};

fn is_reparse(attrs: u32) -> bool {
    attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

fn is_directory(attrs: u32) -> bool {
    attrs & FILE_ATTRIBUTE_DIRECTORY != 0
}

fn blocked(path: &Path) -> S8Error {
    S8Error::ReparsePointBlocked {
        path: path.to_path_buf(),
    }
}

/// `true` if `path` itself is an NTFS reparse point (symlink, junction,
/// mount point, or any other reparse tag). Never follows the reparse point.
pub(crate) fn is_reparse_or_symlink(path: &Path) -> Result<bool, S8Error> {
    let abs = absolute_path(path)?;
    let attrs = file_attributes(&WidePath::verbatim(&abs)?)?;
    Ok(is_reparse(attrs))
}

/// Rejects the operation if any existing component of `abs` (excluding the
/// volume root) is a reparse point. Stops at the first missing component;
/// the subsequent open reports the precise `NotFound` error.
pub(crate) fn ensure_no_reparse_components(abs: &Path) -> Result<(), S8Error> {
    let mut current = PathBuf::new();
    for component in abs.components() {
        current.push(component.as_os_str());
        if !matches!(component, Component::Normal(_)) {
            continue;
        }
        match file_attributes(&WidePath::verbatim(&current)?) {
            Ok(attrs) if is_reparse(attrs) => return Err(blocked(&current)),
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(S8Error::Io(err)),
        }
    }
    Ok(())
}

/// Maps a failed no-follow open into a precise error. Some reparse points
/// (e.g. directory junctions opened without backup semantics) fail to open
/// with access-denied style errors; those are reported as
/// `ReparsePointBlocked`. Sharing/lock violations are preserved verbatim so
/// callers can classify them with [`crate::is_locked_error`].
fn map_open_error(err: io::Error, abs: &Path, reported: &Path) -> S8Error {
    let raw_code = err.raw_os_error().and_then(|c| u32::try_from(c).ok());
    if matches!(
        raw_code,
        Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
    ) {
        return S8Error::FileLocked {
            path: reported.to_path_buf(),
        };
    }
    let reparse_like = matches!(
        raw_code,
        Some(ERROR_ACCESS_DENIED | ERROR_CANT_ACCESS_FILE | ERROR_CANT_RESOLVE_FILENAME)
    );
    if reparse_like && matches!(is_reparse_or_symlink(abs), Ok(true)) {
        return blocked(reported);
    }
    S8Error::Io(err)
}

/// Opens a regular file without following reparse points and verifies the
/// handle: not a reparse point, not a directory, final path == requested.
fn open_verified_file(
    abs: &Path,
    reported: &Path,
    access: u32,
    share: u32,
) -> Result<OwnedHandle, S8Error> {
    let wide = WidePath::verbatim(abs)?;
    let handle = create_file(
        &wide,
        access,
        share,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN,
    )
    .map_err(|err| map_open_error(err, abs, reported))?;

    let info = handle_information(&handle)?;
    if is_reparse(info.dwFileAttributes) {
        // `handle` is dropped (closed) on this early return.
        return Err(blocked(reported));
    }
    if is_directory(info.dwFileAttributes) {
        return Err(S8Error::Platform(format!(
            "target is a directory, not a regular file: {}",
            reported.display()
        )));
    }
    verify_handle_path(&handle, abs, reported)?;
    Ok(handle)
}

/// Read-only scanning open: `GENERIC_READ`, full sharing (never locks user
/// files), no reparse following, final-path verified.
pub(crate) fn open_safe_readonly(path: &Path) -> Result<File, S8Error> {
    let abs = absolute_path(path)?;
    let handle = open_verified_file(
        &abs,
        path,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
    )?;
    Ok(File::from(handle))
}

/// Marks the file behind `h` for deletion on close, through the handle only.
fn mark_delete_on_close(h: &impl AsRawHandle) -> io::Result<()> {
    let raw = raw_handle(h);
    let ex = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE
            | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
            | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    };
    // SAFETY: `raw` is a live handle opened with `DELETE` access and borrowed
    // from `h` for the duration of the call; `ex` is a fully initialised
    // `FILE_DISPOSITION_INFO_EX` and the size passed matches its type exactly.
    let ok = unsafe {
        SetFileInformationByHandle(
            raw,
            FileDispositionInfoEx,
            (&ex as *const FILE_DISPOSITION_INFO_EX).cast(),
            size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    };
    if ok != 0 {
        return Ok(());
    }

    let err = io::Error::last_os_error();
    let unsupported = matches!(
        err.raw_os_error().and_then(|c| u32::try_from(c).ok()),
        Some(ERROR_INVALID_PARAMETER | ERROR_NOT_SUPPORTED | ERROR_INVALID_FUNCTION)
    );
    if !unsupported {
        return Err(err);
    }

    // Legacy file systems (FAT/exFAT, older builds) without the Ex class.
    let legacy = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: same handle invariants as above; `legacy` is a fully initialised
    // `FILE_DISPOSITION_INFO` and the size passed matches its type exactly.
    let ok = unsafe {
        SetFileInformationByHandle(
            raw,
            FileDispositionInfo,
            (&legacy as *const FILE_DISPOSITION_INFO).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Quarantine extraction: verify, read, and delete through one handle.
pub(crate) fn safe_extract_and_delete(target_path: &Path) -> Result<Vec<u8>, S8Error> {
    let abs = absolute_path(target_path)?;
    ensure_no_reparse_components(&abs)?;

    // Deny concurrent writers/deleters while we hold the file so the bytes we
    // return are exactly the bytes we delete.
    let handle = open_verified_file(&abs, target_path, GENERIC_READ | DELETE, FILE_SHARE_READ)?;

    let info = handle_information(&handle)?;
    if info.nNumberOfLinks > 1 {
        // Deleting one name of a multiply hard-linked file would leave the
        // payload reachable elsewhere (and hard links are a classic AV LPE
        // primitive), so refuse instead of reporting a false success.
        return Err(S8Error::Platform(format!(
            "refusing to quarantine a file with {} hard links: {}",
            info.nNumberOfLinks,
            target_path.display()
        )));
    }

    let mut file = File::from(handle);
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;

    mark_delete_on_close(&file)?;
    drop(file);
    Ok(bytes)
}

/// Resolves and normalizes a non-reparse cleanup root directory's final path
/// once per category (`v1.10.2`, N-11 perf optimization) so deleting thousands
/// of cache files does not repeatedly re-open and query the root directory.
pub(crate) fn resolve_cleanup_root_prefix(expected_root: &Path) -> Result<Vec<u16>, S8Error> {
    let root_abs = absolute_path(expected_root)?;
    ensure_no_reparse_components(&root_abs)?;
    let root_handle = create_file(
        &WidePath::verbatim(&root_abs)?,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
    )
    .map_err(|err| map_open_error(err, &root_abs, expected_root))?;
    let info = handle_information(&root_handle)?;
    if is_reparse(info.dwFileAttributes) || !is_directory(info.dwFileAttributes) {
        return Err(blocked(expected_root));
    }
    let mut prefix = normalize_for_compare(&final_path(&root_handle)?);
    if prefix.last().copied() != Some(u16::from(b'\\')) {
        prefix.push(u16::from(b'\\'));
    }
    Ok(prefix)
}

/// Handle-pinned, anti-reparse deletion of a single regular file or empty
/// directory strictly located beneath a pre-resolved `root_prefix` (`v1.10.2`, P0-01 + N-11).
///
/// Opens the target with `FILE_FLAG_OPEN_REPARSE_POINT` (without `FILE_SHARE_DELETE`),
/// rejects any reparse point on the handle, verifies via `GetFinalPathNameByHandleW`
/// that the resolved path matches `target_path` AND stays strictly beneath `root_prefix`,
/// and finally deletes through that exact handle using `FileDispositionInfoEx`.
pub(crate) fn safe_delete_by_handle_with_prefix(
    target_path: &Path,
    root_prefix: &[u16],
    expect_dir: bool,
) -> Result<(), S8Error> {
    let abs = absolute_path(target_path)?;
    ensure_no_reparse_components(&abs)?;

    let flags = if expect_dir {
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS
    } else {
        FILE_FLAG_OPEN_REPARSE_POINT
    };
    let handle = create_file(
        &WidePath::verbatim(&abs)?,
        DELETE | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        OPEN_EXISTING,
        flags,
    )
    .map_err(|err| map_open_error(err, &abs, target_path))?;

    let info = handle_information(&handle)?;
    if is_reparse(info.dwFileAttributes) {
        return Err(blocked(target_path));
    }
    if is_directory(info.dwFileAttributes) != expect_dir {
        return Err(S8Error::Platform(format!(
            "target type mismatch during handle deletion: {}",
            target_path.display()
        )));
    }
    if !expect_dir && info.nNumberOfLinks > 1 {
        return Err(S8Error::Platform(format!(
            "refusing to delete multiply hard-linked file: {}",
            target_path.display()
        )));
    }

    // Pin final path against both the requested path and the pre-resolved allowed root prefix.
    verify_handle_path(&handle, &abs, target_path)?;
    let actual_norm = normalize_for_compare(&final_path(&handle)?);
    if actual_norm.len() <= root_prefix.len() || !actual_norm.starts_with(root_prefix) {
        return Err(blocked(target_path));
    }

    mark_delete_on_close(&handle)?;
    drop(handle);
    Ok(())
}

/// A newly created file that is deleted again (through its handle) unless
/// [`PendingCreate::commit`] is reached.
struct PendingCreate {
    file: Option<File>,
}

impl PendingCreate {
    fn commit(mut self) -> io::Result<()> {
        match self.file.take() {
            Some(file) => file.sync_all(),
            None => Ok(()),
        }
    }
}

impl Drop for PendingCreate {
    fn drop(&mut self) {
        if let Some(file) = self.file.take() {
            // Best-effort rollback; the primary error is already being returned.
            let _ = mark_delete_on_close(&file);
        }
    }
}

/// Quarantine restore: write `plaintext_bytes` to a *new* file at
/// `dest_path`, refusing any reparse point in the path.
pub(crate) fn safe_restore_file(dest_path: &Path, plaintext_bytes: &[u8]) -> Result<(), S8Error> {
    let abs = absolute_path(dest_path)?;
    if abs.file_name().is_none() {
        return Err(S8Error::Platform(format!(
            "destination path has no file name: {}",
            dest_path.display()
        )));
    }
    let parent = abs
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            S8Error::Platform(format!(
                "destination path has no valid parent directory: {}",
                dest_path.display()
            ))
        })?;

    // 1. Ancestor walk over the parent chain.
    ensure_no_reparse_components(parent)?;

    // 2. The destination itself must not exist (in particular, must not be a
    //    planted symlink/junction).
    match file_attributes(&WidePath::verbatim(&abs)?) {
        Ok(attrs) if is_reparse(attrs) => return Err(blocked(dest_path)),
        Ok(_) => {
            return Err(S8Error::Io(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "destination file already exists",
            )))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(S8Error::Io(err)),
    }

    // 3. Pin the parent directory: no FILE_SHARE_DELETE means it cannot be
    //    renamed, deleted, or swapped for a junction while we hold it.
    let parent_wide = WidePath::verbatim(parent)?;
    let parent_handle = create_file(
        &parent_wide,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
    )
    .map_err(|err| map_open_error(err, parent, parent))?;
    let parent_info = handle_information(&parent_handle)?;
    if is_reparse(parent_info.dwFileAttributes) {
        return Err(blocked(parent));
    }
    if !is_directory(parent_info.dwFileAttributes) {
        return Err(S8Error::Platform(format!(
            "destination parent is not a directory: {}",
            parent.display()
        )));
    }
    verify_handle_path(&parent_handle, parent, parent)?;

    // 4. Create-new without following reparse points (fails if the name
    //    appeared in the meantime), then verify the created object's real path.
    let dest_wide = WidePath::verbatim(&abs)?;
    let created = create_file(
        &dest_wide,
        GENERIC_WRITE | DELETE,
        0,
        CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
    )
    .map_err(|err| map_open_error(err, &abs, dest_path))?;

    let mut pending = PendingCreate {
        file: Some(File::from(created)),
    };
    if let Some(file) = pending.file.as_mut() {
        verify_handle_path(&*file, &abs, dest_path)?;
        file.write_all(plaintext_bytes)?;
    }
    pending.commit()?;

    drop(parent_handle);
    Ok(())
}

/// Sets `FILE_ATTRIBUTE_HIDDEN` on an existing regular file (FC-09 canary
/// decoys) through a no-follow, final-path-verified handle, so a planted
/// junction or symlink can never redirect the attribute change.
pub(crate) fn set_hidden_attribute(path: &Path) -> Result<(), S8Error> {
    let abs = absolute_path(path)?;
    ensure_no_reparse_components(&abs)?;
    let handle = open_verified_file(
        &abs,
        path,
        FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
    )?;
    let info = handle_information(&handle)?;
    let basic = FILE_BASIC_INFO {
        // Zero timestamps mean "leave unchanged".
        CreationTime: 0,
        LastAccessTime: 0,
        LastWriteTime: 0,
        ChangeTime: 0,
        FileAttributes: (info.dwFileAttributes | FILE_ATTRIBUTE_HIDDEN) & !FILE_ATTRIBUTE_NORMAL,
    };
    // SAFETY: `handle` is a live file handle opened with FILE_WRITE_ATTRIBUTES;
    // `basic` is a fully initialised FILE_BASIC_INFO and the size passed
    // matches its type exactly. The API does not retain the pointer.
    let ok = unsafe {
        SetFileInformationByHandle(
            raw_handle(&handle),
            FileBasicInfo,
            (&basic as *const FILE_BASIC_INFO).cast(),
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(S8Error::Io(io::Error::last_os_error()));
    }
    Ok(())
}

/// Write-completion probe for the hot-folder shield: `true` while another
/// process still holds `path` open for writing (or with a deny-read share).
///
/// Opens the file read-only, without following reparse points, sharing read
/// and delete but *not* write, and closes it immediately. A sharing
/// violation therefore means a writer is still active (e.g. a browser still
/// streaming a download). Delete sharing is granted so a concurrent rename
/// of `.crdownload` / `.part` files is never blocked by the probe.
pub(crate) fn is_file_write_locked(path: &Path) -> Result<bool, S8Error> {
    let abs = absolute_path(path)?;
    match open_verified_file(
        &abs,
        path,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_DELETE,
    ) {
        Ok(handle) => {
            drop(handle);
            Ok(false)
        }
        Err(S8Error::FileLocked { .. }) => Ok(true),
        Err(err) => Err(err),
    }
}

/// Resolves the real, reparse-resolved location of an existing file or
/// directory as a normalised long-name path (no `\?\` prefix).
///
/// Used only to *compare* paths (e.g. shield exclusion lists against watch
/// roots); it is never used to choose a target for a privileged write.
pub(crate) fn resolve_final_path(path: &Path) -> Result<PathBuf, S8Error> {
    let abs = absolute_path(path)?;
    let wide = WidePath::verbatim(&abs)?;
    let handle = create_file(
        &wide,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
    )?;
    let units = normalize_for_compare(&final_path(&handle)?);
    Ok(PathBuf::from(std::ffi::OsString::from_wide(&units)))
}

struct FindStreamGuard(windows_sys::Win32::Foundation::HANDLE);

impl Drop for FindStreamGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `self.0` was returned by `FindFirstStreamW` and is owned solely by this guard.
            unsafe {
                FindClose(self.0);
            }
        }
    }
}

/// Enumerates non-default NTFS Alternate Data Streams attached to `path` (`v1.7.0`).
///
/// Rejects reparse points before enumeration and gracefully returns an empty vector
/// on non-NTFS filesystems (FAT32 / exFAT).
pub(crate) fn list_alternate_data_streams(
    path: &Path,
) -> Result<Vec<AlternateDataStream>, S8Error> {
    let abs = absolute_path(path)?;
    ensure_no_reparse_components(&abs)?;
    let wide = WidePath::verbatim(&abs)?;

    let mut data: WIN32_FIND_STREAM_DATA =
        // SAFETY: `WIN32_FIND_STREAM_DATA` is a plain C POD struct where all-zero is valid.
        unsafe { std::mem::zeroed() };

    // SAFETY: `wide.as_ptr()` is a NUL-terminated UTF-16 path; `data` is a writable POD buffer.
    let handle = unsafe {
        FindFirstStreamW(
            wide.as_ptr(),
            FindStreamInfoStandard,
            (&mut data as *mut WIN32_FIND_STREAM_DATA).cast(),
            0,
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        let code = io::Error::last_os_error()
            .raw_os_error()
            .and_then(|c| u32::try_from(c).ok());
        if matches!(
            code,
            Some(
                ERROR_HANDLE_EOF
                    | ERROR_INVALID_PARAMETER
                    | ERROR_NOT_SUPPORTED
                    | ERROR_INVALID_FUNCTION
            )
        ) {
            return Ok(Vec::new());
        }
        return Ok(Vec::new());
    }
    let guard = FindStreamGuard(handle);

    let mut streams = Vec::new();
    const MAX_STREAMS: usize = 32;
    loop {
        if streams.len() >= MAX_STREAMS {
            break;
        }
        let nul_pos = data
            .cStreamName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(data.cStreamName.len());
        if let Some(slice) = data.cStreamName.get(..nul_pos) {
            let raw_name = std::ffi::OsString::from_wide(slice)
                .to_string_lossy()
                .into_owned();
            if let Some(clean_name) = normalize_ads_stream_name(&raw_name) {
                let size_bytes = u64::try_from(data.StreamSize).unwrap_or(0);
                let mut stream_path = abs.as_os_str().to_os_string();
                stream_path.push(":");
                stream_path.push(&clean_name);
                streams.push(AlternateDataStream {
                    name: clean_name,
                    stream_path: PathBuf::from(stream_path),
                    size_bytes,
                });
            }
        }

        // SAFETY: `guard.0` is an open stream-find handle and `data` is a writable POD buffer.
        let more =
            unsafe { FindNextStreamW(guard.0, (&mut data as *mut WIN32_FIND_STREAM_DATA).cast()) };
        if more == 0 {
            break;
        }
    }

    Ok(streams)
}

/// Safely reads up to `max_bytes` from an NTFS Alternate Data Stream attached to `path`
/// after verifying `path` has no reparse points and pinning the opened handle back to `path`.
pub(crate) fn read_alternate_data_stream(
    path: &Path,
    stream_name: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, S8Error> {
    if stream_name.is_empty() || stream_name.contains([':', '\\', '/', '\0']) || max_bytes == 0 {
        return Err(S8Error::Platform("invalid ADS stream name".to_string()));
    }
    let abs = absolute_path(path)?;
    ensure_no_reparse_components(&abs)?;

    let mut combined = abs.as_os_str().to_os_string();
    combined.push(":");
    combined.push(stream_name);
    let stream_path = PathBuf::from(combined);
    let wide = WidePath::verbatim(&stream_path)?;

    let handle = create_file(
        &wide,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN,
    )
    .map_err(|err| map_open_error(err, &abs, path))?;

    let info = handle_information(&handle)?;
    if is_reparse(info.dwFileAttributes) || is_directory(info.dwFileAttributes) {
        return Err(blocked(path));
    }
    verify_handle_path(&handle, &abs, path)?;

    let file = File::from(handle);
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        buf.truncate(usize::try_from(max_bytes).unwrap_or(0));
    }
    Ok(buf)
}

fn normalize_ads_stream_name(raw: &str) -> Option<String> {
    // Default unnamed data stream is `::$DATA`.
    if raw.eq_ignore_ascii_case("::$DATA") {
        return None;
    }
    let trimmed = raw.strip_prefix(':')?;
    let name = trimmed
        .strip_suffix(":$DATA")
        .or_else(|| trimmed.strip_suffix(":$data"))
        .unwrap_or(trimmed);
    if name.is_empty() || name.contains([':', '\\', '/', '\0']) {
        return None;
    }
    Some(name.to_string())
}
