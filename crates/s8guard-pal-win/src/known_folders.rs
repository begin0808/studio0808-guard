// SPDX-License-Identifier: MPL-2.0

//! Shell known-folder resolution (`SHGetKnownFolderPath`).
//!
//! Environment variables such as `%USERPROFILE%\Desktop` are wrong whenever
//! a folder is redirected (OneDrive "Known Folder Move", group policy folder
//! redirection). The FC-09 shields watch and protect the folders the user
//! actually sees, so they resolve them through the shell instead.

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::ptr;

use s8guard_types::S8Error;
use windows_sys::core::GUID;
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::UI::Shell::{
    FOLDERID_CommonStartup, FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads,
    FOLDERID_Pictures, FOLDERID_Startup, SHGetKnownFolderPath, KF_FLAG_DONT_VERIFY,
};

/// Upper bound when scanning the returned string for its terminator.
const MAX_KNOWN_FOLDER_UNITS: usize = 32_768;

/// Known folders used by the hot-folder and canary shields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KnownFolder {
    /// `FOLDERID_Downloads`
    Downloads,
    /// `FOLDERID_Desktop`
    Desktop,
    /// `FOLDERID_Documents`
    Documents,
    /// `FOLDERID_Pictures`
    Pictures,
    /// `FOLDERID_Startup` (per-user Start Menu startup folder)
    Startup,
    /// `FOLDERID_CommonStartup` (all-users startup folder)
    CommonStartup,
}

impl KnownFolder {
    fn guid(self) -> GUID {
        match self {
            Self::Downloads => FOLDERID_Downloads,
            Self::Desktop => FOLDERID_Desktop,
            Self::Documents => FOLDERID_Documents,
            Self::Pictures => FOLDERID_Pictures,
            Self::Startup => FOLDERID_Startup,
            Self::CommonStartup => FOLDERID_CommonStartup,
        }
    }
}

/// RAII owner of a `CoTaskMemAlloc`-allocated wide string.
struct CoTaskWideString(*mut u16);

impl Drop for CoTaskWideString {
    fn drop(&mut self) {
        // SAFETY: the pointer was produced by `SHGetKnownFolderPath`, which
        // documents that it must be released with `CoTaskMemFree` whether or
        // not the call succeeded; `CoTaskMemFree(NULL)` is a no-op. It is
        // freed exactly once, here.
        unsafe { CoTaskMemFree(self.0.cast_const().cast()) };
    }
}

/// Resolves the current user's path for `folder` (the folder may not exist).
///
/// # Errors
/// [`S8Error::Platform`] if the shell cannot resolve the folder (for example
/// a service account without a loaded user profile).
pub fn known_folder_path(folder: KnownFolder) -> Result<PathBuf, S8Error> {
    let guid = folder.guid();
    let mut raw: *mut u16 = ptr::null_mut();
    // SAFETY: `guid` is a valid GUID living across the call, a null token
    // selects the current user, and `raw` is a valid out-pointer. Ownership of
    // the returned buffer is transferred to the guard immediately below.
    let hr = unsafe {
        SHGetKnownFolderPath(&guid, KF_FLAG_DONT_VERIFY as u32, ptr::null_mut(), &mut raw)
    };
    let owned = CoTaskWideString(raw);
    if hr < 0 || owned.0.is_null() {
        return Err(S8Error::Platform(format!(
            "SHGetKnownFolderPath({folder:?}) failed: HRESULT 0x{:08X}",
            hr as u32
        )));
    }

    let mut units = Vec::new();
    for i in 0..MAX_KNOWN_FOLDER_UNITS {
        // SAFETY: on success the API returns a NUL-terminated UTF-16 string;
        // we read element by element and stop at the first NUL, so every
        // read is within the allocation. The bound guards against corruption.
        let unit = unsafe { *owned.0.add(i) };
        if unit == 0 {
            break;
        }
        units.push(unit);
    }
    if units.is_empty() {
        return Err(S8Error::Platform(format!(
            "SHGetKnownFolderPath({folder:?}) returned an empty path"
        )));
    }
    Ok(PathBuf::from(OsString::from_wide(&units)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interactive_user_folders_resolve_to_absolute_paths() {
        for folder in [
            KnownFolder::Desktop,
            KnownFolder::Documents,
            KnownFolder::Downloads,
            KnownFolder::Startup,
        ] {
            let path = known_folder_path(folder).expect("known folder");
            assert!(path.is_absolute(), "{folder:?} -> {}", path.display());
        }
    }
}
