// SPDX-License-Identifier: MPL-2.0

//! Removable-drive enumeration for the USB auto-scan shield (`v1.3.0`).
//!
//! Uses pure user-mode Win32 APIs (`GetLogicalDrives` + `GetDriveTypeW`) with
//! zero kernel drivers. Floppy letters (`A:\`, `B:\`) are skipped to avoid
//! legacy hardware stalls.

use std::path::PathBuf;

use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};

/// Win32 `DRIVE_REMOVABLE` constant (2).
const DRIVE_REMOVABLE: u32 = 2;

/// Returns the root paths (e.g. `E:\`, `F:\`) of all currently mounted
/// removable drives (`DRIVE_REMOVABLE`), skipping `A:\` and `B:\`.
#[must_use]
pub fn list_removable_drives() -> Vec<PathBuf> {
    // SAFETY: `GetLogicalDrives` takes no arguments and returns a 26-bit
    // bitmask of mounted drive letters (`0` on error).
    let mask = unsafe { GetLogicalDrives() };
    let mut drives = Vec::new();

    // Start at index 2 ('C') to skip legacy floppy letters A:\ and B:\.
    for idx in 2u8..26u8 {
        if (mask & (1u32 << idx)) == 0 {
            continue;
        }
        let letter = b'A' + idx;
        let wide_root: [u16; 4] = [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0];
        // SAFETY: `wide_root` is a valid, NUL-terminated UTF-16 drive root
        // string (`"X:\\\0"`). `GetDriveTypeW` only reads it synchronously.
        let kind = unsafe { GetDriveTypeW(wide_root.as_ptr()) };
        if kind == DRIVE_REMOVABLE {
            drives.push(PathBuf::from(format!("{}:\\", letter as char)));
        }
    }

    drives
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_removable_drives_returns_valid_root_paths_without_floppies() {
        let drives = list_removable_drives();
        for d in drives {
            let text = d.to_string_lossy();
            assert_eq!(text.len(), 3, "expected X:\\ root, got {text}");
            assert!(!text.starts_with("A:\\") && !text.starts_with("B:\\"));
        }
    }
}
