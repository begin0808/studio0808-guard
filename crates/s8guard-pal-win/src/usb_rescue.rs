// SPDX-License-Identifier: MPL-2.0

//! Removable USB drive hidden-folder rescue & shortcut-worm cleanup (`v1.10.0`).
//!
//! Classic USB shortcut worms hide legitimate user folders/files by setting
//! `FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM` and planting malicious `.lnk`
//! or `autorun.inf` launchers in the drive root.
//!
//! Safety invariants:
//! - Strictly verifies `GetDriveTypeW == DRIVE_REMOVABLE` before touching anything
//!   (refuses `C:\`, fixed disks, network drives, or non-root paths).
//! - Never touches protected OS/recycle directories (`System Volume Information`,
//!   `$RECYCLE.BIN`, `FOUND.000`, `desktop.ini`, etc.).
//! - Never follows NTFS reparse points / symlinks (`FILE_ATTRIBUTE_REPARSE_POINT`).
//! - Returns discovered malicious root `.lnk`/`autorun.inf` lure paths so the daemon
//!   can safely encrypt and quarantine them via `QuarantineVault` rather than silently
//!   destroying user files.

use std::path::{Path, PathBuf};

use s8guard_types::S8Error;
use windows_sys::Win32::Storage::FileSystem::{
    GetDriveTypeW, GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SYSTEM, INVALID_FILE_ATTRIBUTES,
};

use crate::win_util::WidePath;

const DRIVE_REMOVABLE: u32 = 2;

/// OS/system metadata directories and files on USB drives that must NEVER be unhidden or touched.
const PROTECTED_USB_NAMES: &[&str] = &[
    "system volume information",
    "$recycle.bin",
    "recycler",
    "recycled",
    "found.000",
    "found.001",
    "desktop.ini",
    "thumbs.db",
    ".spotlight-v100",
    ".trashes",
    ".fseventsd",
];

/// Binary string fragments inside a root `.lnk` shortcut that indicate a USB shortcut worm.
const WORM_LNK_MARKERS: &[&str] = &[
    "cmd.exe",
    "powershell",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32",
    "/c start",
    " -enc",
    "-windowstyle",
];

/// Outcome of rescuing hidden folders/files on a removable USB drive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawUsbRescueReport {
    pub drive_root: PathBuf,
    pub unhidden_folders: u32,
    pub unhidden_files: u32,
    pub suspicious_lure_paths: Vec<PathBuf>,
    pub skipped_system: u32,
    pub rescued_names: Vec<String>,
}

/// Validates that `drive_root` is a canonical removable drive root (e.g. `E:\`, `F:\`).
pub fn validate_removable_drive_root(drive_root: &Path) -> Result<PathBuf, S8Error> {
    let text = drive_root.to_string_lossy().trim().replace('/', "\\");
    let bytes = text.as_bytes();
    if bytes.len() < 2
        || bytes.len() > 3
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || (bytes.len() == 3 && bytes[2] != b'\\')
    {
        return Err(S8Error::InvalidConfig(format!(
            "無效的隨身碟磁碟機路徑：{text}（僅支援如 E:\\ 之卸除式磁碟）"
        )));
    }
    let letter = bytes[0].to_ascii_uppercase();
    if letter == b'A' || letter == b'B' || letter == b'C' {
        return Err(S8Error::InvalidConfig(format!(
            "基於安全考量，隨身碟救援拒絕操作系統磁碟或軟碟機（{}:\\）",
            letter as char
        )));
    }
    let canonical = format!("{}:\\", letter as char);
    let wide_root: [u16; 4] = [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0];
    // SAFETY: `wide_root` is a valid NUL-terminated UTF-16 drive root string.
    let kind = unsafe { GetDriveTypeW(wide_root.as_ptr()) };
    if kind != DRIVE_REMOVABLE {
        return Err(S8Error::InvalidConfig(format!(
            "磁碟機 {canonical} 並非可卸除式 USB 隨身碟，已拒絕執行救援"
        )));
    }
    Ok(PathBuf::from(canonical))
}

/// Inspects a removable USB drive root, restores hidden/system folders and files,
/// and collects suspicious worm `.lnk` / `autorun.inf` paths for safe quarantine.
pub fn rescue_removable_usb_drive(drive_root: &Path) -> Result<RawUsbRescueReport, S8Error> {
    let canonical = validate_removable_drive_root(drive_root)?;
    rescue_directory_root_inner(&canonical)
}

/// Inner implementation separated for deterministic unit testing on temporary directories.
pub(crate) fn rescue_directory_root_inner(root: &Path) -> Result<RawUsbRescueReport, S8Error> {
    let mut unhidden_folders: u32 = 0;
    let mut unhidden_files: u32 = 0;
    let mut skipped_system: u32 = 0;
    let mut suspicious_lure_paths = Vec::new();
    let mut rescued_names = Vec::new();

    let entries = std::fs::read_dir(root)?;
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            continue;
        };
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let lower = name.to_ascii_lowercase();

        if PROTECTED_USB_NAMES.contains(&lower.as_str()) {
            skipped_system = skipped_system.saturating_add(1);
            continue;
        }

        let Ok(wide) = WidePath::from_os_str(path.as_os_str()) else {
            continue;
        };
        // SAFETY: `wide.as_ptr()` is a NUL-terminated UTF-16 path; read-only attribute query.
        let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
        if attrs == INVALID_FILE_ATTRIBUTES {
            continue;
        }
        // Anti-symlink / anti-junction guard.
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            skipped_system = skipped_system.saturating_add(1);
            continue;
        }

        let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;

        // 1. Flag malicious USB worm lures (`autorun.inf` or weaponized root `.lnk`).
        if !is_dir && (lower == "autorun.inf" || is_suspicious_usb_lnk(&path, &lower)) {
            suspicious_lure_paths.push(path);
            continue;
        }

        // 2. Restore files/folders whose HIDDEN or SYSTEM attributes were set by USB worms.
        let is_hidden_or_sys = (attrs & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)) != 0;
        if is_hidden_or_sys {
            let cleared =
                attrs & !(FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_READONLY);
            let target_attrs = if cleared == 0 {
                if is_dir {
                    FILE_ATTRIBUTE_DIRECTORY
                } else {
                    FILE_ATTRIBUTE_NORMAL
                }
            } else {
                cleared
            };
            // SAFETY: `wide.as_ptr()` is a validated, non-reparse path on the target directory.
            let ok = unsafe { SetFileAttributesW(wide.as_ptr(), target_attrs) };
            if ok != 0 {
                if is_dir {
                    unhidden_folders = unhidden_folders.saturating_add(1);
                } else {
                    unhidden_files = unhidden_files.saturating_add(1);
                }
                if rescued_names.len() < 40 {
                    rescued_names.push(name);
                }
            }
        }
    }

    Ok(RawUsbRescueReport {
        drive_root: root.to_path_buf(),
        unhidden_folders,
        unhidden_files,
        suspicious_lure_paths,
        skipped_system,
        rescued_names,
    })
}

fn is_suspicious_usb_lnk(path: &Path, lower_name: &str) -> bool {
    if !lower_name.ends_with(".lnk") {
        return false;
    }
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if meta.len() > 256 * 1024 {
        return false;
    }
    let Ok(bytes) = std::fs::read(path) else {
        return false;
    };
    let ascii_lower: String = bytes
        .iter()
        .filter(|&&b| b.is_ascii_graphic() || b == b' ')
        .map(|&b| (b as char).to_ascii_lowercase())
        .collect();
    // Also decode simple UTF-16LE ASCII characters (`c\0m\0d\0.\0e\0x\0e\0`).
    let wide_ascii: String = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .filter(|pair| pair[1] == 0 && (pair[0].is_ascii_graphic() || pair[0] == b' '))
        .map(|pair| (pair[0] as char).to_ascii_lowercase())
        .collect();

    WORM_LNK_MARKERS
        .iter()
        .any(|m| ascii_lower.contains(m) || wide_ascii.contains(m))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_system_drive_and_invalid_roots() {
        assert!(validate_removable_drive_root(Path::new(r"C:\")).is_err());
        assert!(validate_removable_drive_root(Path::new(r"A:\")).is_err());
        assert!(validate_removable_drive_root(Path::new(r"C:\Users\test")).is_err());
    }

    #[test]
    fn unhides_worm_hidden_folder_and_detects_lures_while_skipping_os_dirs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hidden_folder = dir.path().join("MyPhotos");
        let sys_folder = dir.path().join("System Volume Information");
        let autorun = dir.path().join("autorun.inf");
        let bad_lnk = dir.path().join("MyPhotos.lnk");
        let clean_file = dir.path().join("notes.txt");

        std::fs::create_dir(&hidden_folder).expect("create hidden folder");
        std::fs::create_dir(&sys_folder).expect("create sys folder");
        std::fs::write(&autorun, b"[AutoRun]\r\nopen=worm.exe\r\n").expect("autorun");
        std::fs::write(&bad_lnk, b"L\x00\x00\x00cmd.exe /c start worm.vbs").expect("bad lnk");
        std::fs::write(&clean_file, b"hello").expect("clean file");

        let wide_hidden = WidePath::from_os_str(hidden_folder.as_os_str()).expect("wide");
        // SAFETY: Test-only attribute setup inside temp dir.
        let set_ok = unsafe {
            SetFileAttributesW(
                wide_hidden.as_ptr(),
                FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM,
            )
        };
        assert_ne!(set_ok, 0);

        let report = rescue_directory_root_inner(dir.path()).expect("rescue");
        assert_eq!(report.unhidden_folders, 1);
        assert_eq!(report.unhidden_files, 0);
        assert_eq!(report.skipped_system, 1);
        assert_eq!(report.suspicious_lure_paths.len(), 2);
        assert!(report.rescued_names.contains(&"MyPhotos".to_string()));

        // Verify HIDDEN and SYSTEM bits were cleared.
        // SAFETY: Read-only attribute query on test folder.
        let attrs_after = unsafe { GetFileAttributesW(wide_hidden.as_ptr()) };
        assert_eq!(
            attrs_after & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM),
            0
        );
    }

    #[test]
    fn rescues_traditional_chinese_hidden_folders_cleanly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let zh_folder = dir.path().join("教學投影片");
        std::fs::create_dir(&zh_folder).expect("create zh folder");
        let wide = WidePath::from_os_str(zh_folder.as_os_str()).expect("wide");
        // SAFETY: Test-only attribute setup inside isolated temp directory.
        let ok = unsafe {
            SetFileAttributesW(wide.as_ptr(), FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)
        };
        assert_ne!(ok, 0);

        let report = rescue_directory_root_inner(dir.path()).expect("rescue");
        assert_eq!(report.unhidden_folders, 1);
        assert!(report.rescued_names.contains(&"教學投影片".to_string()));
    }
}
