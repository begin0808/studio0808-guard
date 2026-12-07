// SPDX-License-Identifier: MPL-2.0

//! Privacy-safe Windows temporary file & browser cache cleaner (`v1.10.1`).
//!
//! Strict safety & privacy invariants:
//! - ONLY inspects/cleans regenerable user cache directories (`%TEMP%` and Chromium/Firefox
//!   image/code cache folders across all user profiles).
//! - NEVER touches browser passwords (`Login Data`), cookies, sessions, history,
//!   bookmarks, saved forms, or user documents.
//! - Hard-refuses system-shared temp paths (`C:\Windows\Temp`, `%SystemRoot%`,
//!   `systemprofile`) so a privileged service can never be coerced into deleting
//!   attacker-planted junctions in shared directories (P0-01 / P1-01 fix).
//! - Deletes strictly via verified Win32 file handles (`fs_guard::safe_delete_by_handle`,
//!   `FILE_FLAG_OPEN_REPARSE_POINT` + `GetFinalPathNameByHandleW` + `FileDispositionInfoEx`)
//!   so ancestor junction TOCTOU swaps are blocked.
//! - Skips recently modified files and directories (< 10 minutes old) to avoid
//!   interfering with active installers or running applications.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use windows_sys::Win32::Storage::FileSystem::{
    GetFileAttributesW, FILE_ATTRIBUTE_REPARSE_POINT, INVALID_FILE_ATTRIBUTES,
};

use crate::fs_guard;
use crate::win_util::WidePath;

/// Minimum age for `%TEMP%` files and empty directories before cleanup (10 minutes).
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

/// Returns `true` if `path` points to a system-shared or `LocalSystem` profile
/// directory (e.g. `C:\Windows\Temp` or `systemprofile`) that must NEVER be cleaned.
#[must_use]
pub fn is_forbidden_system_cleanup_root(path: &Path) -> bool {
    let norm = path
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    if norm.contains("\\systemprofile\\") || norm.ends_with("\\systemprofile") {
        return true;
    }
    if norm.contains("\\windows\\temp") || norm.ends_with("\\windows\\temp") {
        return true;
    }
    if let Ok(sys_root) = std::env::var("SystemRoot") {
        let sr = sys_root
            .trim()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        if !sr.is_empty() && (norm == sr || norm.starts_with(&format!("{sr}\\"))) {
            return true;
        }
    }
    false
}

/// Scans safe temporary and browser cache directories for the current user (read-only dry run).
#[must_use]
pub fn scan_safe_cleanup_targets() -> RawSafeCleanupSummary {
    run_cleanup_pass(false)
}

/// Deletes safe temporary and browser cache files for the current user using handle-pinned
/// anti-reparse deletion (skipping locked, recent, system, and reparse entries).
#[must_use]
pub fn execute_safe_cleanup() -> RawSafeCleanupSummary {
    run_cleanup_pass(true)
}

fn collect_chromium_cache_roots(user_data_dir: &Path, out: &mut Vec<PathBuf>) {
    if !user_data_dir.is_dir()
        || is_reparse_point(user_data_dir)
        || is_forbidden_system_cleanup_root(user_data_dir)
    {
        return;
    }
    let Ok(entries) = std::fs::read_dir(user_data_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let prof = entry.path();
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if name != "default" && !name.starts_with("profile ") {
            continue;
        }
        if !prof.is_dir() || is_reparse_point(&prof) {
            continue;
        }
        for sub in [
            prof.join("Cache").join("Cache_Data"),
            prof.join("Code Cache"),
        ] {
            if sub.is_dir() && !is_reparse_point(&sub) {
                out.push(sub);
            }
        }
    }
}

fn run_cleanup_pass(delete: bool) -> RawSafeCleanupSummary {
    let mut categories = Vec::new();
    let now = SystemTime::now();

    // 1. Windows User Temp (`%TEMP%`) — strictly refuses `C:\Windows\Temp` / `systemprofile`.
    let mut temp_roots = Vec::new();
    if let Ok(temp) = std::env::var("TEMP") {
        let p = PathBuf::from(temp.trim());
        if p.is_dir() && !is_forbidden_system_cleanup_root(&p) && !is_reparse_point(&p) {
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

    // 2. Chromium browser caches across Default + Profile * (strictly Cache & Code Cache only!)
    let mut browser_cache_roots = Vec::new();
    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        let base = PathBuf::from(local_app.trim());
        if base.is_dir() && !is_forbidden_system_cleanup_root(&base) && !is_reparse_point(&base) {
            for ud in [
                base.join("Google").join("Chrome").join("User Data"),
                base.join("Microsoft").join("Edge").join("User Data"),
                base.join("BraveSoftware")
                    .join("Brave-Browser")
                    .join("User Data"),
            ] {
                collect_chromium_cache_roots(&ud, &mut browser_cache_roots);
            }

            // Firefox cache2/entries only (never touches places.sqlite / logins.json / cookies.sqlite)
            let ff_profiles = base.join("Mozilla").join("Firefox").join("Profiles");
            if ff_profiles.is_dir() && !is_reparse_point(&ff_profiles) {
                if let Ok(entries) = std::fs::read_dir(ff_profiles) {
                    for entry in entries.flatten() {
                        let prof = entry.path();
                        if is_reparse_point(&prof) {
                            continue;
                        }
                        let c2 = prof.join("cache2").join("entries");
                        if c2.is_dir() && !is_reparse_point(&c2) {
                            browser_cache_roots.push(c2);
                        }
                    }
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
        if is_forbidden_system_cleanup_root(root) || is_reparse_point(root) {
            continue;
        }
        let root_prefix = if delete {
            let Ok(prefix) = fs_guard::resolve_cleanup_root_prefix(root) else {
                continue;
            };
            Some(prefix)
        } else {
            None
        };
        walk_cache_dir(
            root_prefix.as_deref(),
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

fn is_too_recent(meta: &std::fs::Metadata, min_age: Option<Duration>, now: SystemTime) -> bool {
    let Some(age_floor) = min_age else {
        return false;
    };
    if let Ok(modified) = meta.modified() {
        match now.duration_since(modified) {
            Ok(elapsed) => elapsed < age_floor,
            // Future timestamp -> skip safely.
            Err(_) => true,
        }
    } else {
        false
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_cache_dir(
    root_prefix: Option<&[u16]>,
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
            let dir_too_recent = is_too_recent(&meta, min_age, now);
            walk_cache_dir(
                root_prefix,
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
            if delete && !dir_too_recent {
                if let Some(prefix) = root_prefix {
                    // Handle-pinned removal of empty cache subdirectories (never follows junctions).
                    let _ = fs_guard::safe_delete_by_handle_with_prefix(&path, prefix, true);
                }
            }
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        *visited = visited.saturating_add(1);

        if is_too_recent(&meta, min_age, now) {
            continue;
        }

        let len = meta.len();
        if delete {
            let deleted = match root_prefix {
                Some(prefix) => {
                    fs_guard::safe_delete_by_handle_with_prefix(&path, prefix, false).is_ok()
                }
                None => false,
            };
            if deleted {
                *file_count = file_count.saturating_add(1);
                *total_bytes = total_bytes.saturating_add(len);
            } else {
                *skipped_locked = skipped_locked.saturating_add(1);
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
    fn refuses_system_shared_temp_and_systemprofile_roots() {
        assert!(is_forbidden_system_cleanup_root(Path::new(
            r"C:\Windows\Temp"
        )));
        assert!(is_forbidden_system_cleanup_root(Path::new(
            r"C:\Windows\System32\config\systemprofile\AppData\Local"
        )));
        assert!(!is_forbidden_system_cleanup_root(Path::new(
            r"C:\Users\Teacher\AppData\Local\Temp"
        )));
    }

    #[test]
    fn scans_and_cleans_cache_files_by_handle_cleanly() {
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
        assert!(!sub.exists());
    }

    #[test]
    fn discovers_multi_profile_chromium_caches_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ud = dir.path().join("User Data");
        let p0 = ud.join("Default").join("Cache").join("Cache_Data");
        let p1 = ud.join("Profile 1").join("Code Cache");
        let secrets = ud.join("Profile 1").join("Login Data");
        std::fs::create_dir_all(&p0).expect("p0");
        std::fs::create_dir_all(&p1).expect("p1");
        std::fs::write(&secrets, b"secret-db").expect("secrets");

        let mut roots = Vec::new();
        collect_chromium_cache_roots(&ud, &mut roots);
        assert_eq!(roots.len(), 2);
        assert!(roots.contains(&p0));
        assert!(roots.contains(&p1));
    }
}
