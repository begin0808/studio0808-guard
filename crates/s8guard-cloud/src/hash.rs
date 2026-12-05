// SPDX-License-Identifier: MPL-2.0

//! Zero-PII query parameter types.
//!
//! [`Sha256Hex`] can only be constructed from a strict `^[0-9a-f]{64}$` string (or a raw
//! 32-byte digest), and [`CloudFileType`] is a closed set of coarse type codes. Every
//! outbound request body is built exclusively from these two types, so a file path,
//! file content, user name or host name can never reach the network by construction.

use std::fmt;

use serde::{Serialize, Serializer};

use crate::error::CloudError;

/// Exact length of a hex-encoded SHA-256 digest.
pub const SHA256_HEX_LEN: usize = 64;

/// A validated, lowercase, 64-character hexadecimal SHA-256 digest.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Sha256Hex(String);

impl Sha256Hex {
    /// Parses a strict `^[0-9a-f]{64}$` string.
    ///
    /// Uppercase hex, surrounding whitespace, paths (`C:\Users\...`), or any other input
    /// is rejected locally. The error never echoes the rejected input (it may be a path).
    pub fn parse(candidate: &str) -> Result<Self, CloudError> {
        let bytes = candidate.as_bytes();
        if bytes.len() != SHA256_HEX_LEN {
            return Err(CloudError::InvalidSha256 {
                reason: "expected exactly 64 characters",
            });
        }
        if !bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(CloudError::InvalidSha256 {
                reason: "expected lowercase hexadecimal characters [0-9a-f] only",
            });
        }
        Ok(Self(candidate.to_string()))
    }

    /// Encodes a raw 32-byte SHA-256 digest as lowercase hex.
    #[must_use]
    pub fn from_digest(digest: &[u8; 32]) -> Self {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(SHA256_HEX_LEN);
        for byte in digest {
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        Self(out)
    }

    /// Returns the validated lowercase hex string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Sha256Hex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sha256Hex({})", self.0)
    }
}

impl fmt::Display for Sha256Hex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for Sha256Hex {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

/// Coarse file type code sent alongside a hash (the only other field allowed on the wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CloudFileType {
    /// Windows Portable Executable (detected by `MZ` content magic).
    Pe,
    /// Script file (`.ps1`, `.vbs`, `.js`, `.bat`, ...), opt-in via `cloud_query_scripts`.
    Script,
}

impl CloudFileType {
    /// Wire code (`"pe"` / `"script"`).
    #[must_use]
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::Pe => "pe",
            Self::Script => "script",
        }
    }

    /// Parses a strict wire code.
    pub fn from_code(code: &str) -> Result<Self, CloudError> {
        match code {
            "pe" => Ok(Self::Pe),
            "script" => Ok(Self::Script),
            _ => Err(CloudError::InvalidFileType),
        }
    }
}

impl Serialize for CloudFileType {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_code())
    }
}

/// Script extensions eligible for cloud lookups when `cloud_query_scripts == true`.
pub const SCRIPT_EXTENSIONS: &[&str] = &[
    "ps1", "psm1", "psd1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "bat", "cmd", "sct",
];

/// Plain-text, image, audio and video extensions that are never queried (unless the
/// content itself is a PE executable masquerading behind the extension).
pub const NEVER_QUERY_EXTENSIONS: &[&str] = &[
    // Plain text & data.
    "txt", "log", "md", "csv", "tsv", "json", "xml", "yaml", "yml", "ini", "cfg", "conf", "toml",
    // Images.
    "png", "jpg", "jpeg", "gif", "bmp", "webp", "ico", "svg", "tif", "tiff", "heic", "avif",
    "raw", // Audio.
    "mp3", "wav", "flac", "aac", "ogg", "m4a", "wma", "opus", // Video.
    "mp4", "mkv", "avi", "mov", "wmv", "webm", "flv", "m4v", "mpg", "mpeg",
];

/// Decides whether a file is eligible for a cloud reputation lookup.
///
/// - Content with a PE `MZ` magic is always an executable (`Pe`), whatever its name says:
///   a real image/text/media file never starts with a PE header, so a PE renamed to
///   `.jpg` is still treated as the executable it is.
/// - Otherwise, plain text / image / audio / video extensions are never eligible.
/// - Scripts are eligible only when `include_scripts` is `true`.
/// - Everything else is not eligible.
///
/// Callers must additionally skip files that passed OS code-signature verification.
#[must_use]
pub fn classify_for_cloud(
    is_pe_content: bool,
    file_name: &str,
    include_scripts: bool,
) -> Option<CloudFileType> {
    if is_pe_content {
        return Some(CloudFileType::Pe);
    }
    let ext = file_name
        .rsplit_once('.')
        .map(|(_, ext)| ext.to_ascii_lowercase())?;
    if NEVER_QUERY_EXTENSIONS.contains(&ext.as_str()) {
        return None;
    }
    if include_scripts && SCRIPT_EXTENSIONS.contains(&ext.as_str()) {
        return Some(CloudFileType::Script);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_sha256_validation() {
        let ok = "a".repeat(64);
        assert!(Sha256Hex::parse(&ok).is_ok());
        assert!(Sha256Hex::parse(&"A".repeat(64)).is_err());
        assert!(Sha256Hex::parse(&"a".repeat(63)).is_err());
        assert!(Sha256Hex::parse(&"a".repeat(65)).is_err());
        assert!(Sha256Hex::parse(&format!(" {}", "a".repeat(63))).is_err());
        assert!(Sha256Hex::parse(&"g".repeat(64)).is_err());
        assert!(Sha256Hex::parse("C:\\Users\\secret.exe").is_err());
        let path_64 = format!("C:\\Users\\{}", "x".repeat(55));
        assert_eq!(path_64.len(), 64);
        let err = Sha256Hex::parse(&path_64).expect_err("path rejected");
        assert!(!err.to_string().contains("Users"));
    }

    #[test]
    fn digest_encoding_is_lowercase_hex() {
        let mut digest = [0u8; 32];
        digest[0] = 0xAB;
        digest[31] = 0x0F;
        let hex = Sha256Hex::from_digest(&digest);
        assert_eq!(hex.as_str().len(), 64);
        assert!(hex.as_str().starts_with("ab00"));
        assert!(hex.as_str().ends_with("0f"));
        assert!(Sha256Hex::parse(hex.as_str()).is_ok());
    }

    #[test]
    fn file_type_filter() {
        assert_eq!(
            classify_for_cloud(true, "tool.exe", false),
            Some(CloudFileType::Pe)
        );
        assert_eq!(
            classify_for_cloud(true, "holiday.jpg", false),
            Some(CloudFileType::Pe)
        );
        assert_eq!(classify_for_cloud(false, "notes.txt", true), None);
        assert_eq!(classify_for_cloud(false, "photo.PNG", true), None);
        assert_eq!(classify_for_cloud(false, "movie.mp4", true), None);
        assert_eq!(classify_for_cloud(false, "song.mp3", true), None);
        assert_eq!(classify_for_cloud(false, "run.ps1", false), None);
        assert_eq!(
            classify_for_cloud(false, "run.PS1", true),
            Some(CloudFileType::Script)
        );
        assert_eq!(classify_for_cloud(false, "README", true), None);
        assert_eq!(classify_for_cloud(false, "broken.exe", true), None);
        assert_eq!(CloudFileType::from_code("pe"), Ok(CloudFileType::Pe));
        assert!(CloudFileType::from_code("C:\\x").is_err());
    }
}
