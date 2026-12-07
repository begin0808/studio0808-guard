// SPDX-License-Identifier: MPL-2.0

//! Privacy-safe Windows temporary file & browser cache cleaner (`v1.10.0`).
//!
//! Strict safety & privacy whitelist:
//! - ONLY inspects/cleans regenerable cache directories (`%TEMP%` and Chromium/Firefox
//!   image/code cache folders).
//! - NEVER touches browser passwords (`Login Data`), cookies, sessions, history,
//!   bookmarks, saved forms, or user documents.
//! - Skips recently modified temp files (< 10 minutes old) to avoid interfering with
//!   active installers or running applications.
//! - Strictly refuses symlinks and NTFS junctions (`FILE_ATTRIBUTE_REPARSE_POINT`).

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use windows_sys::Win32::Storage::FileSystem::{
    GetFileAttributesW, FILE_ATTRIBUTE_REPARSE_POINT, INVALID_FILE_ATTRIBUTES,
};

use crate::win_util::WidePath;

/// Minimum age for `%TEMP%` files before cleanup (10 minutes) to avoid breaking active installers.
const TEMP_MIN_AGE: Duration = Duration::from_secs(600);
/// Hard cap on files visited per category to keep scan/cleanup snappy and bounded.
const MAX_FILES_PER_CATEGORY: usize = 50_000;

/// One cleanable cache category with dry-run or post-cleanup counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawCleanupCategory {
    pub id: String,
    pub label_zh: String,
    pub label_en: String,
    pub file_count: u64,
    pub total_bytes: u64,
    pub skipped_locked: u64,
}

/// Complete dry-run scan or executed cleanup summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSafeCleanupSummary {
    pub executed: bool,
    pub total_files: u64,
    pub total_bytes: u64,
    pub skipped_locked: u64,
    pub categories: Vec<RawCleanupCategory>,
}

/// Scans safe temporary and browser cache directories (read-only dry run).
#[must_use]
pub fn scan_safe_cleanup_targets() -> RawSafeCleanupSummary {
    run_cleanup_pass(false)
}

/// Deletes safe temporary and browser cache files (skipping locked, recent, and reparse entries).
#[must_use]
pub fn execute_safe_cleanup() -> RawSafeCleanupSummary {
    run_cleanup_pass(true)
}

fn run_cleanup_pass(delete: bool) -> RawSafeCleanupSummary {
    let mut categories = Vec::new();
    let now = SystemTime::now();

    // 1. Windows User Temp (`%TEMP%`)
    let mut temp_roots = Vec::new();
    if let Ok(temp) = std::env::var("TEMP") {
        let p = PathBuf::from(temp.trim());
        if p.is_dir() {
            temp_roots.push(p);
        }
    }
    categories.push(process_category(
        "windows_temp",
        "Windows 使用者暫存檔（%TEMP%，略過 10 分鐘內使用中檔案）",
        "Windows User Temp (%TEMP%, skips files < 10m old)",
        &temp_roots,
        Some(TEMP_MIN_AGE),
        now,
        delete,
    ));

    // 2. Chromium browser caches (Chrome / Edge / Brave — strictly Cache & Code Cache only!)
    let mut browser_cache_roots = Vec::new();
    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        let base = PathBuf::from(local_app.trim());
        let chromium_profiles = [
            base.join("Google")
                .join("Chrome")
                .join("User Data")
                .join("Default"),
            base.join("Microsoft")
                .join("Edge")
                .join("User Data")
                .join("Default"),
            base.join("BraveSoftware")
                .join("Brave-Browser")
                .join("User Data")
                .join("Default"),
        ];
        for prof in chromium_profiles {
            for sub in [
                prof.join("Cache").join("Cache_Data"),
                prof.join("Code Cache"),
            ] {
                if sub.is_dir() {
                    browser_cache_roots.push(sub);
                }
            }
        }

        // Firefox cache2/entries only (never touches places.sqlite / logins.json / cookies.sqlite)
        let ff_profiles = base.join("Mozilla").join("Firefox").join("Profiles");
        if let Ok(entries) = std::fs::read_dir(ff_profiles) {
            for entry in entries.flatten() {
                let c2 = entry.path().join("cache2").join("entries");
                if c2.is_dir() {
                    browser_cache_roots.push(c2);
                }
            }
        }
    }

    categories.push(process_category(
        "browser_cache",
        "瀏覽器圖片與網頁快取（Chrome / Edge / Brave / Firefox，絕不動密碼與登入）",
        "Browser Web/Image Caches (Chrome / Edge / Brave / Firefox — zero passwords/cookies touched)",
        &browser_cache_roots,
        None,
        now,
        delete,
    ));

    let total_files = categories.iter().map(|c| c.file_count).sum();
    let total_bytes = categories.iter().map(|c| c.total_bytes).sum();
    let skipped_locked = categories.iter().map(|c| c.skipped_locked).sum();

    RawSafeCleanupSummary {
        executed: delete,
        total_files,
        total_bytes,
        skipped_locked,
        categories,
    }
}

pub(crate) fn process_category(
    id: &str,
    label_zh: &str,
    label_en: &str,
    roots: &[PathBuf],
    min_age: Option<Duration>,
    now: SystemTime,
    delete: bool,
) -> RawCleanupCategory {
    let mut file_count: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut skipped_locked: u64 = 0;
    let mut visited: usize = 0;

    for root in roots {
        if is_reparse_point(root) {
            continue;
        }
        walk_cache_dir(
            root,
            0,
            min_age,
            now,
            delete,
            &mut visited,
            &mut file_count,
            &mut total_bytes,
            &mut skipped_locked,
        );
    }

    RawCleanupCategory {
        id: id.to_string(),
        label_zh: label_zh.to_string(),
        label_en: label_en.to_string(),
        file_count,
        total_bytes,
        skipped_locked,
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_cache_dir(
    dir: &Path,
    depth: usize,
    min_age: Option<Duration>,
    now: SystemTime,
    delete: bool,
    visited: &mut usize,
    file_count: &mut u64,
    total_bytes: &mut u64,
    skipped_locked: &mut u64,
) {
    if depth > 6 || *visited >= MAX_FILES_PER_CATEGORY {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry_res in entries {
        if *visited >= MAX_FILES_PER_CATEGORY {
            break;
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        let path = entry.path();
        if is_reparse_point(&path) {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            walk_cache_dir(
                &path,
                depth + 1,
                min_age,
                now,
                delete,
                visited,
                file_count,
                total_bytes,
                skipped_locked,
            );
            if delete {
                // Opportunistically remove empty cache subdirectories (ignore non-empty errors).
                let _ = std::fs::remove_dir(&path);
            }
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        *visited = visited.saturating_add(1);

        if let Some(age_floor) = min_age {
            if let Ok(modified) = meta.modified() {
                if let Ok(elapsed) = now.duration_since(modified) {
                    if elapsed < age_floor {
                        continue;
                    }
                } else {
                    // Future timestamp -> skip safely.
                    continue;
                }
            }
        }

        let len = meta.len();
        if delete {
            match std::fs::remove_file(&path) {
                Ok(()) => {
                    *file_count = file_count.saturating_add(1);
                    *total_bytes = total_bytes.saturating_add(len);
                }
                Err(_) => {
                    *skipped_locked = skipped_locked.saturating_add(1);
                }
            }
        } else {
            *file_count = file_count.saturating_add(1);
            *total_bytes = total_bytes.saturating_add(len);
        }
    }
}

fn is_reparse_point(path: &Path) -> bool {
    let Ok(wide) = WidePath::from_os_str(path.as_os_str()) else {
        return true;
    };
    // SAFETY: Read-only Win32 attribute check on NUL-terminated UTF-16 path.
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_and_cleans_cache_files_cleanly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let f1 = dir.path().join("cache_01.tmp");
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).expect("sub");
        let f2 = sub.join("img.bin");
        std::fs::write(&f1, vec![b'x'; 2048]).expect("write f1");
        std::fs::write(&f2, vec![b'y'; 4096]).expect("write f2");

        let dry = process_category(
            "test_cache",
            "測試",
            "Test",
            &[dir.path().to_path_buf()],
            None,
            SystemTime::now(),
            false,
        );
        assert_eq!(dry.file_count, 2);
        assert_eq!(dry.total_bytes, 6144);
        assert!(f1.exists() && f2.exists());

        let cleaned = process_category(
            "test_cache",
            "測試",
            "Test",
            &[dir.path().to_path_buf()],
            None,
            SystemTime::now(),
            true,
        );
        assert_eq!(cleaned.file_count, 2);
        assert_eq!(cleaned.total_bytes, 6144);
        assert!(!f1.exists() && !f2.exists());
    }
}
