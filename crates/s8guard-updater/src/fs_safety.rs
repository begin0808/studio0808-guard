// SPDX-License-Identifier: MPL-2.0

//! Pure-safe (`#![forbid(unsafe_code)]`) filesystem guard helpers for
//! `s8guard-updater`.
//!
//! Enforces Red Line 2 (Anti-LPE / Anti-Symlink / Anti-NTFS-Reparse-Point) and
//! Red Line 3 (bounded reads) on all manifest, key, staging, and update writes.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use s8guard_types::S8Error;
use uuid::Uuid;

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Returns `true` if `meta` represents a symlink or Windows NTFS reparse point
/// (junction / mount point / symlink).
pub(crate) fn is_meta_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }

    false
}

/// Converts a relative path into an absolute lexical path without calling
/// `fs::canonicalize` (which would follow symlinks or junctions).
pub(crate) fn absolutize_without_following(path: &Path) -> Result<PathBuf, S8Error> {
    let base = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };

    let mut normalized = PathBuf::new();
    for component in base.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    normalized.push(component.as_os_str());
                }
            }
            other => normalized.push(other.as_os_str()),
        }
    }

    Ok(normalized)
}

/// Walks every existing normal path component from root to leaf and rejects
/// any symbolic link or Windows NTFS reparse point.
pub(crate) fn ensure_no_reparse_ancestors(path: &Path) -> Result<(), S8Error> {
    let mut current = PathBuf::new();

    for component in path.components() {
        current.push(component.as_os_str());
        if matches!(component, Component::Normal(_)) {
            match fs::symlink_metadata(&current) {
                Ok(meta) => {
                    if is_meta_reparse_or_symlink(&meta) {
                        return Err(S8Error::ReparsePointBlocked { path: current });
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => break,
                Err(err) => return Err(S8Error::Io(err)),
            }
        }
    }

    Ok(())
}

/// Verifies `path` (if it already exists) is not a symlink or NTFS reparse point.
pub(crate) fn ensure_path_not_reparse_if_exists(path: &Path) -> Result<(), S8Error> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_meta_reparse_or_symlink(&meta) {
                return Err(S8Error::ReparsePointBlocked {
                    path: path.to_path_buf(),
                });
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(S8Error::Io(err)),
    }
}

/// Safely creates (if missing) and verifies that `dir` and all of its ancestors
/// contain no symlinks or NTFS reparse points.
pub(crate) fn ensure_safe_dir(dir: &Path) -> Result<PathBuf, S8Error> {
    let resolved = absolutize_without_following(dir)?;
    ensure_no_reparse_ancestors(&resolved)?;
    fs::create_dir_all(&resolved)?;

    let meta = fs::symlink_metadata(&resolved)?;
    if is_meta_reparse_or_symlink(&meta) {
        return Err(S8Error::ReparsePointBlocked { path: resolved });
    }
    if !meta.is_dir() {
        return Err(S8Error::Engine(format!(
            "expected directory, found non-directory path: {}",
            resolved.display()
        )));
    }

    Ok(resolved)
}

/// Verifies that an existing directory and its ancestors contain no reparse points.
pub(crate) fn verify_existing_safe_dir(dir: &Path) -> Result<PathBuf, S8Error> {
    let resolved = absolutize_without_following(dir)?;
    ensure_no_reparse_ancestors(&resolved)?;

    let meta = fs::symlink_metadata(&resolved)?;
    if is_meta_reparse_or_symlink(&meta) {
        return Err(S8Error::ReparsePointBlocked { path: resolved });
    }
    if !meta.is_dir() {
        return Err(S8Error::Engine(format!(
            "path is not a directory: {}",
            resolved.display()
        )));
    }

    Ok(resolved)
}

/// Safely reads a regular file into memory with a strict upper bound in bytes,
/// rejecting any symlink or NTFS reparse point along its path.
pub(crate) fn read_file_bounded_safe(path: &Path, max_bytes: u64) -> Result<Vec<u8>, S8Error> {
    let resolved = absolutize_without_following(path)?;
    ensure_no_reparse_ancestors(&resolved)?;

    let meta = fs::symlink_metadata(&resolved)?;
    if is_meta_reparse_or_symlink(&meta) {
        return Err(S8Error::ReparsePointBlocked { path: resolved });
    }
    if !meta.is_file() {
        return Err(S8Error::Engine(format!(
            "expected regular file: {}",
            resolved.display()
        )));
    }
    if meta.len() > max_bytes {
        return Err(S8Error::FileTooLarge {
            size_bytes: meta.len(),
            max_bytes,
        });
    }

    let file = File::open(&resolved)?;
    let mut limited = file.take(max_bytes.saturating_add(1));
    let cap = usize::try_from(meta.len().min(64 * 1024)).unwrap_or(64 * 1024);
    let mut buf = Vec::with_capacity(cap);
    limited.read_to_end(&mut buf)?;

    if (buf.len() as u64) > max_bytes {
        return Err(S8Error::FileTooLarge {
            size_bytes: buf.len() as u64,
            max_bytes,
        });
    }

    Ok(buf)
}

/// Atomically writes `bytes` to `dest` via a sibling temporary file (`create_new` +
/// `sync_all` + `rename`), verifying no reparse points along the path.
pub(crate) fn write_atomic_safe(dest: &Path, bytes: &[u8]) -> Result<(), S8Error> {
    let resolved = absolutize_without_following(dest)?;
    let parent = resolved.parent().ok_or_else(|| {
        S8Error::Engine(format!(
            "cannot atomically write path without parent directory: {}",
            resolved.display()
        ))
    })?;

    ensure_safe_dir(parent)?;
    ensure_path_not_reparse_if_exists(&resolved)?;

    let file_name = resolved
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("s8guard");
    let tmp_path = parent.join(format!(".{file_name}.{}.tmp", Uuid::new_v4()));

    let write_res: Result<(), S8Error> = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    // Re-check destination right before rename.
    ensure_path_not_reparse_if_exists(&resolved)?;

    if let Err(err) = fs::rename(&tmp_path, &resolved) {
        let _ = fs::remove_file(&tmp_path);
        return Err(S8Error::Io(err));
    }

    Ok(())
}

/// Writes a brand-new sensitive file (such as an Ed25519 `.sec` signing key) with
/// `create_new(true)` (never overwriting an existing key) and `0o600` mode on Unix.
pub(crate) fn write_new_secret_file(dest: &Path, bytes: &[u8]) -> Result<(), S8Error> {
    let resolved = absolutize_without_following(dest)?;
    let parent = resolved.parent().ok_or_else(|| {
        S8Error::Engine(format!(
            "cannot write secret file without parent directory: {}",
            resolved.display()
        ))
    })?;

    ensure_safe_dir(parent)?;
    ensure_path_not_reparse_if_exists(&resolved)?;

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(&resolved)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}
