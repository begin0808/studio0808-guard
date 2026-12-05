// SPDX-License-Identifier: MPL-2.0

//! Signed update manifest contract (`manifest.json`) and SemVer application
//! version verification for Studio0808 Guard (`s8guard-updater`).

use chrono::{DateTime, Utc};
use s8guard_core::decode_hex;
use s8guard_types::S8Error;
use semver::Version;
use serde::{Deserialize, Serialize};

/// Canonical filename for the signed update manifest.
pub const MANIFEST_FILENAME: &str = "manifest.json";

/// Canonical filename for the detached 64-byte Ed25519 manifest signature.
pub const MANIFEST_SIG_FILENAME: &str = "manifest.json.sig";

/// Filename used to persist the active verified manifest in the local state directory.
pub const CURRENT_MANIFEST_FILENAME: &str = "current_manifest.json";

/// Maximum accepted manifest JSON file size (1 MiB, anti-DoS).
pub const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

/// Cryptographically signed update manifest (`manifest.json`, `ARCHITECTURE.md` Section 6.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateManifest {
    /// Strictly monotonically increasing signature database version (e.g. `2026120401`).
    pub db_version: u64,
    /// UTC timestamp when the bundle and manifest were signed.
    pub published_at: DateTime<Utc>,
    /// Lowercase 64-character hexadecimal SHA-256 of `s8db-v{db_version}.bundle.zst`.
    pub bundle_sha256: String,
    /// Download URL for the compressed signature bundle.
    pub bundle_url: String,
    /// Minimum application SemVer compatible with this signature bundle.
    pub min_app_version: String,
    /// Latest available Studio0808 Guard application SemVer.
    pub latest_app_version: String,
    /// Signed official download URL for the latest application installer.
    pub app_download_url: String,
    /// Optional SHA-256 checksum of the latest official application installer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_installer_sha256: Option<String>,
    /// Optional human-readable release notes summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_notes: Option<String>,
    /// Emergency Kill-Switch whitelist SHA-256 digests embedded directly in the signed manifest.
    #[serde(default)]
    pub killswitch_whitelist_hashes: Vec<String>,
}

impl UpdateManifest {
    /// Returns the canonical compressed bundle filename `s8db-v{db_version}.bundle.zst`.
    #[must_use]
    pub fn bundle_filename(&self) -> String {
        format!("s8db-v{}.bundle.zst", self.db_version)
    }

    /// Parses and validates an [`UpdateManifest`] from raw UTF-8 JSON bytes.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, S8Error> {
        let manifest: Self =
            serde_json::from_slice(bytes).map_err(|err| S8Error::SignatureInvalid {
                reason: format!("failed to parse signed manifest JSON: {err}"),
            })?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Validates all structural, hash, and SemVer invariants of this manifest.
    pub fn validate(&self) -> Result<(), S8Error> {
        if self.db_version == 0 {
            return Err(S8Error::InvalidConfig(
                "manifest db_version must be greater than 0".to_string(),
            ));
        }

        decode_hex(&self.bundle_sha256).map_err(|_| {
            S8Error::InvalidConfig(format!(
                "manifest bundle_sha256 is not a valid 64-char hex SHA-256: '{}'",
                self.bundle_sha256
            ))
        })?;

        if self.bundle_url.trim().is_empty() {
            return Err(S8Error::InvalidConfig(
                "manifest bundle_url cannot be empty".to_string(),
            ));
        }

        Version::parse(self.min_app_version.trim()).map_err(|err| {
            S8Error::InvalidConfig(format!(
                "manifest min_app_version '{}' is not valid SemVer: {err}",
                self.min_app_version
            ))
        })?;

        Version::parse(self.latest_app_version.trim()).map_err(|err| {
            S8Error::InvalidConfig(format!(
                "manifest latest_app_version '{}' is not valid SemVer: {err}",
                self.latest_app_version
            ))
        })?;

        if let Some(ref installer_hash) = self.app_installer_sha256 {
            decode_hex(installer_hash).map_err(|_| {
                S8Error::InvalidConfig(format!(
                    "manifest app_installer_sha256 is not a valid 64-char hex SHA-256: '{installer_hash}'"
                ))
            })?;
        }

        for hash in &self.killswitch_whitelist_hashes {
            decode_hex(hash).map_err(|_| {
                S8Error::InvalidConfig(format!(
                    "manifest killswitch_whitelist_hashes entry is not valid 64-char hex SHA-256: '{hash}'"
                ))
            })?;
        }

        Ok(())
    }
}

/// Structured result of comparing the running application SemVer against a signed [`UpdateManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppVersionCheck {
    /// Currently running application SemVer.
    pub current_version: String,
    /// Latest available application SemVer advertised by the signed manifest.
    pub latest_version: String,
    /// Minimum application SemVer required by this signature bundle.
    pub min_supported_version: String,
    /// `true` when `latest_version > current_version`.
    pub update_available: bool,
    /// `true` when `current_version < min_supported_version`.
    pub upgrade_required: bool,
    /// Signed official application download URL.
    pub app_download_url: String,
    /// Optional signed SHA-256 checksum of the application installer.
    pub app_installer_sha256: Option<String>,
    /// Optional signed release notes summary.
    pub release_notes: Option<String>,
}

/// Evaluates whether a newer Studio0808 Guard application release is available or required
/// by comparing `current_app_version` against `manifest` using strict [`semver::Version`] rules.
pub fn check_app_version(
    manifest: &UpdateManifest,
    current_app_version: &str,
) -> Result<AppVersionCheck, S8Error> {
    let current = Version::parse(current_app_version.trim()).map_err(|err| {
        S8Error::InvalidConfig(format!(
            "current_app_version '{current_app_version}' is not valid SemVer: {err}"
        ))
    })?;
    let latest = Version::parse(manifest.latest_app_version.trim()).map_err(|err| {
        S8Error::InvalidConfig(format!(
            "manifest latest_app_version '{}' is not valid SemVer: {err}",
            manifest.latest_app_version
        ))
    })?;
    let min_supported = Version::parse(manifest.min_app_version.trim()).map_err(|err| {
        S8Error::InvalidConfig(format!(
            "manifest min_app_version '{}' is not valid SemVer: {err}",
            manifest.min_app_version
        ))
    })?;

    Ok(AppVersionCheck {
        current_version: current.to_string(),
        latest_version: latest.to_string(),
        min_supported_version: min_supported.to_string(),
        update_available: latest > current,
        upgrade_required: current < min_supported,
        app_download_url: manifest.app_download_url.clone(),
        app_installer_sha256: manifest.app_installer_sha256.clone(),
        release_notes: manifest.release_notes.clone(),
    })
}

/// Convenience wrapper comparing `CARGO_PKG_VERSION` against `manifest`.
pub fn check_current_app_version(manifest: &UpdateManifest) -> Result<AppVersionCheck, S8Error> {
    check_app_version(manifest, env!("CARGO_PKG_VERSION"))
}
