// SPDX-License-Identifier: MPL-2.0

//! Bridge-side input validation.
//!
//! The daemon validates everything again, but the UI bridge is the first gate:
//! it rejects malformed paths, UNC / device namespace paths (which would make
//! the privileged daemon authenticate to a remote SMB host — NTLM relay /
//! credential leak), parent-directory traversal and oversized payloads before
//! anything is put on the pipe.

use std::path::{Component, Path, PathBuf, Prefix};

use crate::error::{UiError, UiResult};

/// Maximum number of explicit scan targets per request (drag & drop / picker).
pub const MAX_SCAN_TARGETS: usize = 256;
/// Maximum UTF-16-ish path length accepted (Win32 long path ceiling).
pub const MAX_PATH_CHARS: usize = 32_767;
/// Maximum length of a user-visible threat name passed to `QuarantineFile`.
pub const MAX_THREAT_NAME_CHARS: usize = 256;

/// Validates a single user-supplied local filesystem path.
pub fn validate_local_path(raw: &str) -> UiResult<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(UiError::InvalidInput("path is empty".to_string()));
    }
    if trimmed.chars().count() > MAX_PATH_CHARS {
        return Err(UiError::InvalidInput("path is too long".to_string()));
    }
    if trimmed.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(UiError::InvalidInput(
            "path contains control characters".to_string(),
        ));
    }

    let path = Path::new(trimmed);
    if !path.is_absolute() {
        return Err(UiError::InvalidInput(format!(
            "path must be absolute: {trimmed}"
        )));
    }

    for component in path.components() {
        match component {
            Component::Prefix(prefix) => match prefix.kind() {
                // Plain `C:\` and the long-path form `\\?\C:\` are local drives.
                Prefix::Disk(_) | Prefix::VerbatimDisk(_) => {}
                // `\\server\share`, `\\?\UNC\...`, `\\.\device` are refused.
                _ => {
                    return Err(UiError::InvalidInput(format!(
                        "network (UNC) and device paths are not allowed: {trimmed}"
                    )));
                }
            },
            Component::ParentDir => {
                return Err(UiError::InvalidInput(format!(
                    "parent directory components ('..') are not allowed: {trimmed}"
                )));
            }
            Component::RootDir | Component::CurDir | Component::Normal(_) => {}
        }
    }

    // Non-Windows dev hosts: refuse `//host/...` style network roots too.
    if trimmed.starts_with("//") || trimmed.starts_with(r"\\") {
        let is_verbatim_disk = trimmed.len() > 6
            && trimmed.starts_with(r"\\?\")
            && trimmed.as_bytes().get(5).is_some_and(|b| *b == b':');
        if !is_verbatim_disk {
            return Err(UiError::InvalidInput(format!(
                "network (UNC) and device paths are not allowed: {trimmed}"
            )));
        }
    }

    Ok(path.to_path_buf())
}

/// Validates a list of scan targets.
pub fn validate_scan_targets(raw: &[String]) -> UiResult<Vec<PathBuf>> {
    if raw.len() > MAX_SCAN_TARGETS {
        return Err(UiError::InvalidInput(format!(
            "too many scan targets ({} > {MAX_SCAN_TARGETS})",
            raw.len()
        )));
    }
    let mut out: Vec<PathBuf> = Vec::with_capacity(raw.len());
    for item in raw {
        let p = validate_local_path(item)?;
        if !out.contains(&p) {
            out.push(p);
        }
    }
    Ok(out)
}

/// Validates a threat label supplied for manual quarantine.
pub fn validate_threat_name(raw: &str) -> UiResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok("Manual.Quarantine".to_string());
    }
    if trimmed.chars().count() > MAX_THREAT_NAME_CHARS {
        return Err(UiError::InvalidInput("threat name is too long".to_string()));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(UiError::InvalidInput(
            "threat name contains control characters".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Parses a UUID supplied by the frontend.
pub fn parse_uuid(raw: &str) -> UiResult<uuid::Uuid> {
    uuid::Uuid::parse_str(raw.trim())
        .map_err(|_| UiError::InvalidInput(format!("invalid identifier: {raw}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn accepts_local_drive_paths() {
        assert!(validate_local_path(r"C:\Users\demo\Downloads").is_ok());
        assert!(validate_local_path(r"  D:\data\file.bin  ").is_ok());
        assert!(validate_local_path(r"\\?\C:\very\long\path").is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn rejects_unc_device_relative_and_traversal() {
        assert!(validate_local_path(r"\\attacker\share\x.exe").is_err());
        assert!(validate_local_path(r"\\?\UNC\attacker\share").is_err());
        assert!(validate_local_path(r"\\.\PhysicalDrive0").is_err());
        assert!(validate_local_path(r"relative\path").is_err());
        assert!(validate_local_path(r"C:\Users\..\Windows\System32").is_err());
        assert!(validate_local_path("").is_err());
        assert!(validate_local_path("C:\\a\u{0}b").is_err());
        assert!(validate_local_path("C:\\a\nb").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn scan_targets_are_deduplicated_and_capped() {
        let ok = validate_scan_targets(&[r"C:\a".to_string(), r"C:\a".to_string()]);
        assert_eq!(ok.map(|v| v.len()).ok(), Some(1));
        let too_many: Vec<String> = (0..=MAX_SCAN_TARGETS)
            .map(|i| format!(r"C:\f{i}"))
            .collect();
        assert!(validate_scan_targets(&too_many).is_err());
    }

    #[test]
    fn threat_name_and_uuid_validation() {
        assert_eq!(
            validate_threat_name("  ").ok().as_deref(),
            Some("Manual.Quarantine")
        );
        assert!(validate_threat_name("Bad\u{7}Name").is_err());
        assert!(validate_threat_name(&"x".repeat(MAX_THREAT_NAME_CHARS + 1)).is_err());
        assert!(parse_uuid("not-a-uuid").is_err());
        assert!(parse_uuid(&uuid::Uuid::nil().to_string()).is_ok());
    }
}
