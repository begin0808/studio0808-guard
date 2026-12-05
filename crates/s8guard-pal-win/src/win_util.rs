// SPDX-License-Identifier: MPL-2.0

//! Low-level Win32 helpers: NUL-terminated wide paths, RAII file handles,
//! attribute queries, and final-path (anti-TOCTOU) verification.

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::{Component, Path, PathBuf};
use std::ptr;

use s8guard_types::S8Error;
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Globalization::{CompareStringOrdinal, CSTR_EQUAL};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFileAttributesW, GetFileInformationByHandle, GetFinalPathNameByHandleW,
    GetLongPathNameW, BY_HANDLE_FILE_INFORMATION, FILE_NAME_NORMALIZED, INVALID_FILE_ATTRIBUTES,
    VOLUME_NAME_DOS,
};

/// Upper bound for Win32 wide path buffers (NT paths are limited to 32,767
/// UTF-16 units, plus prefix and terminator headroom).
const MAX_WIDE_PATH: usize = 32_768 + 16;

const BACKSLASH: u16 = b'\\' as u16;

/// An owned, NUL-terminated UTF-16 string with no interior NULs.
///
/// The invariant (exactly one trailing NUL, none elsewhere) is established by
/// the constructors and is what makes passing [`WidePath::as_ptr`] to Win32
/// `PCWSTR` parameters sound.
#[derive(Clone)]
pub(crate) struct WidePath {
    buf: Vec<u16>,
}

impl WidePath {
    /// Builds a NUL-terminated wide string from UTF-16 units (no terminator).
    pub(crate) fn from_units(units: impl IntoIterator<Item = u16>) -> Result<Self, S8Error> {
        let mut buf: Vec<u16> = units.into_iter().collect();
        if buf.contains(&0) {
            return Err(S8Error::Platform(
                "path or string contains an interior NUL character".to_string(),
            ));
        }
        buf.push(0);
        Ok(Self { buf })
    }

    /// Builds a NUL-terminated wide string from an `OsStr`.
    pub(crate) fn from_os_str(value: &OsStr) -> Result<Self, S8Error> {
        Self::from_units(value.encode_wide())
    }

    /// Builds the `\\?\` (verbatim) form of an *absolute* path so Win32 calls
    /// bypass `MAX_PATH` and perform no further path rewriting.
    pub(crate) fn verbatim(abs: &Path) -> Result<Self, S8Error> {
        let units: Vec<u16> = abs.as_os_str().encode_wide().collect();
        if starts_with_ascii(&units, r"\\?\") || starts_with_ascii(&units, r"\\.\") {
            return Self::from_units(units);
        }
        if starts_with_ascii(&units, r"\\") {
            // UNC: \\server\share\x  ->  \\?\UNC\server\share\x
            let tail = units.get(2..).unwrap_or_default();
            return Self::from_units(r"\\?\UNC\".encode_utf16().chain(tail.iter().copied()));
        }
        Self::from_units(r"\\?\".encode_utf16().chain(units))
    }

    /// Pointer suitable for a Win32 `PCWSTR` argument. Valid while `self` lives.
    pub(crate) fn as_ptr(&self) -> *const u16 {
        self.buf.as_ptr()
    }

    /// The UTF-16 units without the trailing NUL.
    pub(crate) fn units(&self) -> &[u16] {
        self.buf.split_last().map_or(&[], |(_, rest)| rest)
    }
}

fn starts_with_ascii(units: &[u16], prefix: &str) -> bool {
    let prefix: Vec<u16> = prefix.encode_utf16().collect();
    units.len() >= prefix.len() && units.iter().zip(prefix.iter()).all(|(a, b)| a == b)
}

/// Resolves `path` to an absolute, lexically normalised path (no `.`/`..`).
///
/// Uses `GetFullPathNameW` semantics through `std::path::absolute`, which never
/// resolves symlinks or junctions; the reparse-point checks happen later on
/// the opened handle.
pub(crate) fn absolute_path(path: &Path) -> Result<PathBuf, S8Error> {
    if path.as_os_str().is_empty() {
        return Err(S8Error::Platform("empty path".to_string()));
    }
    let abs = std::path::absolute(path)?;
    if abs
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(S8Error::Platform(format!(
            "path traversal components are not allowed: {}",
            path.display()
        )));
    }
    Ok(abs)
}

/// Thin wrapper over `CreateFileW` returning an RAII [`OwnedHandle`].
pub(crate) fn create_file(
    path: &WidePath,
    access: u32,
    share: u32,
    disposition: u32,
    flags_and_attributes: u32,
) -> io::Result<OwnedHandle> {
    // SAFETY: `path.as_ptr()` points to a NUL-terminated UTF-16 buffer owned by
    // `path`, which outlives this call. A null `lpSecurityAttributes` (default
    // descriptor, non-inheritable handle) and a null `hTemplateFile` are both
    // documented as valid. No pointers are retained by the API after return.
    let raw = unsafe {
        CreateFileW(
            path.as_ptr(),
            access,
            share,
            ptr::null(),
            disposition,
            flags_and_attributes,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a valid handle freshly returned by `CreateFileW`, owned
    // exclusively by us and not stored anywhere else, so transferring it into
    // an `OwnedHandle` (which calls `CloseHandle` exactly once on drop) is sound.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw as RawHandle) })
}

/// Returns the raw Win32 `HANDLE` borrowed from an owned handle-like object.
pub(crate) fn raw_handle(h: &impl AsRawHandle) -> HANDLE {
    h.as_raw_handle() as HANDLE
}

/// `GetFileAttributesW` (does not follow a terminal reparse point).
pub(crate) fn file_attributes(path: &WidePath) -> io::Result<u32> {
    // SAFETY: `path` is a valid NUL-terminated wide string living across the call.
    let attrs = unsafe { GetFileAttributesW(path.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        return Err(io::Error::last_os_error());
    }
    Ok(attrs)
}

/// `GetFileInformationByHandle` on an open handle.
pub(crate) fn handle_information(h: &impl AsRawHandle) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `h` is a live handle borrowed for the duration of the call and
    // `info` is a properly aligned, writable `BY_HANDLE_FILE_INFORMATION`.
    let ok = unsafe { GetFileInformationByHandle(raw_handle(h), &mut info) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info)
}

/// Runs a Win32 "fill a wide buffer, or report the required size" API with a
/// bounded number of resize retries.
fn read_wide_buffer(mut call: impl FnMut(&mut [u16]) -> u32) -> io::Result<Vec<u16>> {
    let mut buf = vec![0u16; 512];
    for _ in 0..4 {
        let written = call(&mut buf) as usize;
        if written == 0 {
            return Err(io::Error::last_os_error());
        }
        if written < buf.len() {
            buf.truncate(written);
            return Ok(buf);
        }
        if written > MAX_WIDE_PATH {
            break;
        }
        // On a too-small buffer the API returns the required size including NUL.
        buf.resize(written + 1, 0);
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "Win32 path exceeds the maximum supported length",
    ))
}

/// `GetFinalPathNameByHandleW(FILE_NAME_NORMALIZED | VOLUME_NAME_DOS)`: the
/// real, reparse-resolved path of the object behind `h`.
pub(crate) fn final_path(h: &impl AsRawHandle) -> io::Result<Vec<u16>> {
    let raw = raw_handle(h);
    read_wide_buffer(|buf| {
        let cap = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        // SAFETY: `raw` is a live handle borrowed from `h` for the whole call,
        // `buf` is a writable buffer of exactly `cap` UTF-16 units, and the API
        // writes at most `cap` units (including the NUL) into it.
        unsafe {
            GetFinalPathNameByHandleW(
                raw,
                buf.as_mut_ptr(),
                cap,
                FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
            )
        }
    })
}

/// `GetLongPathNameW`: expands 8.3 short components of an existing path.
fn long_path(path: &WidePath) -> io::Result<Vec<u16>> {
    read_wide_buffer(|buf| {
        let cap = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        // SAFETY: `path` is a NUL-terminated input string alive for the call;
        // `buf` is a writable output buffer of exactly `cap` UTF-16 units.
        unsafe { GetLongPathNameW(path.as_ptr(), buf.as_mut_ptr(), cap) }
    })
}

/// Normalises a Win32 path for comparison: strips the `\\?\` / `\\?\UNC\`
/// prefixes and trailing separators (keeping a drive root such as `C:\`).
pub(crate) fn normalize_for_compare(units: &[u16]) -> Vec<u16> {
    let mut out: Vec<u16> = if starts_with_ascii(units, r"\\?\UNC\") {
        let mut v: Vec<u16> = r"\\".encode_utf16().collect();
        v.extend_from_slice(units.get(8..).unwrap_or_default());
        v
    } else if starts_with_ascii(units, r"\\?\") {
        units.get(4..).unwrap_or_default().to_vec()
    } else {
        units.to_vec()
    };
    while out.len() > 3 && out.last() == Some(&BACKSLASH) {
        out.pop();
    }
    out
}

/// Case-insensitive ordinal comparison, matching NTFS name semantics.
pub(crate) fn paths_equal(a: &[u16], b: &[u16]) -> bool {
    let (Ok(len_a), Ok(len_b)) = (i32::try_from(a.len()), i32::try_from(b.len())) else {
        return false;
    };
    if a.is_empty() || b.is_empty() {
        return a.is_empty() && b.is_empty();
    }
    // SAFETY: both pointers reference initialised slices of exactly
    // `len_a` / `len_b` UTF-16 units that outlive the call; explicit lengths
    // are passed, so no NUL terminator is required.
    let result = unsafe { CompareStringOrdinal(a.as_ptr(), len_a, b.as_ptr(), len_b, 1) };
    result == CSTR_EQUAL
}

/// Anti-TOCTOU check: the object actually opened by `h` must live at
/// `expected_abs`. If any ancestor directory was (or was swapped into) a
/// junction, symlink or mount point, the reparse-resolved final path differs
/// and the operation is refused with `ReparsePointBlocked { reported }`.
pub(crate) fn verify_handle_path(
    h: &impl AsRawHandle,
    expected_abs: &Path,
    reported: &Path,
) -> Result<(), S8Error> {
    let actual = normalize_for_compare(&final_path(h)?);
    let expected_wide = WidePath::verbatim(expected_abs)?;

    if paths_equal(&actual, &normalize_for_compare(expected_wide.units())) {
        return Ok(());
    }

    // Slow path: the caller may have used 8.3 short names (e.g. `C:\PROGRA~1`)
    // while the normalised final path always uses long names.
    if let Ok(long) = long_path(&expected_wide) {
        if paths_equal(&actual, &normalize_for_compare(&long)) {
            return Ok(());
        }
    }

    Err(S8Error::ReparsePointBlocked {
        path: reported.to_path_buf(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn wide_path_rejects_interior_nul() {
        assert!(WidePath::from_units(w("C:\\a\0b")).is_err());
        let ok = WidePath::from_units(w("C:\\ab")).expect("valid wide path");
        assert_eq!(ok.units(), w("C:\\ab").as_slice());
    }

    #[test]
    fn verbatim_prefixes_drive_and_unc_paths() {
        let drive = WidePath::verbatim(Path::new(r"C:\Windows\System32")).expect("drive");
        assert_eq!(drive.units(), w(r"\\?\C:\Windows\System32").as_slice());

        let unc = WidePath::verbatim(Path::new(r"\\server\share\f.txt")).expect("unc");
        assert_eq!(unc.units(), w(r"\\?\UNC\server\share\f.txt").as_slice());

        let already = WidePath::verbatim(Path::new(r"\\?\D:\x")).expect("verbatim");
        assert_eq!(already.units(), w(r"\\?\D:\x").as_slice());
    }

    #[test]
    fn normalization_strips_prefixes_and_trailing_separators() {
        assert_eq!(normalize_for_compare(&w(r"\\?\C:\Temp\")), w(r"C:\Temp"));
        assert_eq!(normalize_for_compare(&w(r"\\?\C:\")), w(r"C:\"));
        assert_eq!(
            normalize_for_compare(&w(r"\\?\UNC\srv\share\a")),
            w(r"\\srv\share\a")
        );
    }

    #[test]
    fn path_comparison_is_case_insensitive_but_exact() {
        assert!(paths_equal(
            &w(r"C:\Windows\System32"),
            &w(r"c:\WINDOWS\system32")
        ));
        assert!(!paths_equal(
            &w(r"C:\Windows\System32"),
            &w(r"C:\Windows\System")
        ));
        assert!(!paths_equal(&w(r"C:\Temp\link\x"), &w(r"C:\Temp\real\x")));
    }

    #[test]
    fn absolute_path_rejects_empty_and_verbatim_traversal() {
        assert!(absolute_path(Path::new("")).is_err());
        assert!(absolute_path(Path::new(r"\\?\C:\Temp\..\Windows")).is_err());
        let abs = absolute_path(Path::new(r"C:\Temp\a\..\b")).expect("lexical normalisation");
        assert_eq!(abs, PathBuf::from(r"C:\Temp\b"));
    }
}
