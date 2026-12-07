// SPDX-License-Identifier: MPL-2.0

//! Runtime application configuration and security boundary validation.

use serde::{Deserialize, Serialize};

use crate::secret::{deserialize_optional_api_key, ApiKey};
use crate::S8Error;

/// Default maximum single-file deep scan size (256 MB).
pub const DEFAULT_MAX_FILE_SIZE_MB: u64 = 256;
/// Hard upper bound for configurable maximum single-file deep scan size (4096 MB).
pub const MAX_ALLOWED_FILE_SIZE_MB: u64 = 4096;
/// Default and hard maximum archive nesting depth (anti-zip-bomb red line).
pub const DEFAULT_MAX_ARCHIVE_DEPTH: u8 = 5;
/// Hard maximum allowed archive nesting depth.
pub const MAX_ALLOWED_ARCHIVE_DEPTH: u8 = 5;
/// Default and hard maximum cumulative extracted archive size in MB (anti-zip-bomb red line).
pub const DEFAULT_MAX_ARCHIVE_EXTRACT_MB: u64 = 512;
/// Hard maximum allowed cumulative extracted archive size in MB.
pub const MAX_ALLOWED_ARCHIVE_EXTRACT_MB: u64 = 512;
/// Minimum heuristic sensitivity level (conservative, near-zero false positives).
pub const MIN_HEURISTIC_SENSITIVITY: u8 = 1;
/// Default balanced heuristic sensitivity level.
pub const DEFAULT_HEURISTIC_SENSITIVITY: u8 = 2;
/// Maximum heuristic sensitivity level (aggressive).
pub const MAX_HEURISTIC_SENSITIVITY: u8 = 3;
/// Maximum number of user-configured scan exclusions (`v1.4.0`).
pub const MAX_EXCLUDED_PATHS: usize = 64;
/// Maximum number of user-configured custom ransomware canary folders (`v1.7.0`).
pub const MAX_CUSTOM_CANARY_PATHS: usize = 32;
/// Minimum scheduled scan interval in days.
pub const MIN_SCHEDULED_SCAN_INTERVAL_DAYS: u8 = 1;
/// Default scheduled scan interval in days (weekly).
pub const DEFAULT_SCHEDULED_SCAN_INTERVAL_DAYS: u8 = 7;
/// Maximum scheduled scan interval in days.
pub const MAX_SCHEDULED_SCAN_INTERVAL_DAYS: u8 = 30;
/// Default local hour for scheduled automatic quick scans (03:00).
pub const DEFAULT_SCHEDULED_SCAN_HOUR: u8 = 3;
/// Default quarantine retention period in days (`0` = keep indefinitely, `v1.6.0`).
pub const DEFAULT_QUARANTINE_MAX_DAYS: u16 = 30;
/// Maximum configurable quarantine retention period in days.
pub const MAX_QUARANTINE_DAYS: u16 = 3650;
/// Default maximum cumulative quarantine vault size in MiB (`0` = unlimited, `v1.6.0`).
pub const DEFAULT_QUARANTINE_MAX_SIZE_MB: u64 = 2048;
/// Maximum configurable quarantine vault size cap in MiB.
pub const MAX_QUARANTINE_SIZE_MB: u64 = 65_536;

/// Global configuration for Studio0808 Guard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppConfig {
    /// When `true`, hard short-circuits all cloud lookups and automatic update downloads.
    pub offline_mode: bool,
    /// Maximum file size in MiB eligible for deep content scanning (default 256).
    pub max_file_size_mb: u64,
    /// Maximum archive nesting depth (1..=5, default 5).
    pub max_archive_depth: u8,
    /// Maximum total extracted bytes per archive in MiB (1..=512, default 512).
    pub max_archive_extract_mb: u64,
    /// Heuristic sensitivity level: 1 (conservative) ..= 3 (aggressive).
    pub heuristic_sensitivity: u8,
    /// Whether critical threats should be automatically quarantined (default `false`).
    pub auto_quarantine_critical: bool,
    /// Phase 2: Enable real-time hot-folder monitoring.
    pub realtime_hot_folders_enabled: bool,
    /// Phase 2: Enable ransomware canary decoy shield.
    pub canary_shield_enabled: bool,
    /// Phase 2 (FC-10): Enable real-time process & command-line behavior shield.
    #[serde(default)]
    pub behavior_shield_enabled: bool,
    /// Automatically scan newly inserted removable USB drives for USB worms and malware (default `true`).
    #[serde(default = "default_usb_shield_enabled")]
    pub usb_shield_enabled: bool,
    /// Monitor clipboard locally for ClickFix fake-CAPTCHA malicious shell commands (default `true`, `v1.10.0`).
    #[serde(default = "default_true")]
    pub clipboard_guard_enabled: bool,
    /// User-trusted local files or directories excluded from scanning (max 64, `v1.4.0`).
    #[serde(default)]
    pub excluded_paths: Vec<String>,
    /// User-configured additional folders protected by ransomware canary decoys (max 32, `v1.7.0`).
    #[serde(default)]
    pub custom_canary_paths: Vec<String>,
    /// Enable periodic automatic quick scans (`v1.4.0`).
    #[serde(default)]
    pub scheduled_scan_enabled: bool,
    /// Days between scheduled quick scans (`1` = daily, `7` = weekly, `1..=30`).
    #[serde(default = "default_scheduled_scan_interval_days")]
    pub scheduled_scan_interval_days: u8,
    /// Local wall-clock hour (`0..=23`) to trigger scheduled quick scans (default `3` = 03:00).
    #[serde(default = "default_scheduled_scan_hour")]
    pub scheduled_scan_hour: u8,
    /// Defer scheduled quick scans while running on laptop battery power (default `true`, `v1.6.0`).
    #[serde(default = "default_true")]
    pub pause_scheduled_on_battery: bool,
    /// Suppress non-urgent Toast alerts and defer scheduled scans during fullscreen games/presentations (default `true`, `v1.6.0`).
    #[serde(default = "default_true")]
    pub dnd_fullscreen_enabled: bool,
    /// Automatically delete quarantined files older than N days (`0` = never expire, default `30`, `v1.6.0`).
    #[serde(default = "default_quarantine_max_days")]
    pub quarantine_max_days: u16,
    /// Automatically prune oldest quarantined files when vault exceeds N MiB (`0` = unlimited, default `2048`, `v1.6.0`).
    #[serde(default = "default_quarantine_max_size_mb")]
    pub quarantine_max_size_mb: u64,
    /// Cloud SHA-256 reputation lookup endpoint URL.
    pub cloud_endpoint_url: String,
    /// Signed update manifest URL.
    pub update_manifest_url: String,
    /// FC-11: Also query cloud reputation for script files (`.ps1`, `.vbs`, `.js`, `.bat`, ...).
    /// Portable executables are always eligible; scripts are opt-in (default `false`).
    #[serde(default)]
    pub cloud_query_scripts: bool,
    /// FC-11: Optional Bring-Your-Own-Key third-party hash reputation providers.
    #[serde(default)]
    pub cloud_byok: CloudByokConfig,
}

/// FC-11: Optional personal API keys for third-party SHA-256 hash lookup providers.
///
/// Keys are stored only in the daemon's local `config.json`, are zeroized on drop,
/// masked in `Debug`, redacted before leaving the daemon over IPC, and are only ever
/// sent to their own provider (never to the Studio0808 edge API).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudByokConfig {
    /// abuse.ch MalwareBazaar `Auth-Key` (`get_info` hash lookup).
    #[serde(
        default,
        deserialize_with = "deserialize_optional_api_key",
        skip_serializing_if = "Option::is_none"
    )]
    pub malwarebazaar_api_key: Option<ApiKey>,
    /// VirusTotal v3 `x-apikey` (`GET /api/v3/files/{sha256}` hash lookup).
    #[serde(
        default,
        deserialize_with = "deserialize_optional_api_key",
        skip_serializing_if = "Option::is_none"
    )]
    pub virustotal_api_key: Option<ApiKey>,
}

impl CloudByokConfig {
    /// Returns a copy with every configured key replaced by the IPC redaction marker.
    #[must_use]
    pub fn redacted(&self) -> Self {
        Self {
            malwarebazaar_api_key: self
                .malwarebazaar_api_key
                .as_ref()
                .map(|_| ApiKey::redacted_marker()),
            virustotal_api_key: self
                .virustotal_api_key
                .as_ref()
                .map(|_| ApiKey::redacted_marker()),
        }
    }

    /// Replaces any redaction markers with the corresponding key from `previous`
    /// (a marker with no previously stored key becomes `None`).
    pub fn restore_redacted_from(&mut self, previous: &Self) {
        restore_slot(
            &mut self.malwarebazaar_api_key,
            previous.malwarebazaar_api_key.as_ref(),
        );
        restore_slot(
            &mut self.virustotal_api_key,
            previous.virustotal_api_key.as_ref(),
        );
    }
}

fn restore_slot(slot: &mut Option<ApiKey>, previous: Option<&ApiKey>) {
    if slot.as_ref().is_some_and(ApiKey::is_redacted_marker) {
        *slot = previous.filter(|k| !k.is_redacted_marker()).cloned();
    }
}

fn default_usb_shield_enabled() -> bool {
    true
}

fn default_true() -> bool {
    true
}

fn default_scheduled_scan_interval_days() -> u8 {
    DEFAULT_SCHEDULED_SCAN_INTERVAL_DAYS
}

fn default_scheduled_scan_hour() -> u8 {
    DEFAULT_SCHEDULED_SCAN_HOUR
}

fn default_quarantine_max_days() -> u16 {
    DEFAULT_QUARANTINE_MAX_DAYS
}

fn default_quarantine_max_size_mb() -> u64 {
    DEFAULT_QUARANTINE_MAX_SIZE_MB
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            offline_mode: false,
            max_file_size_mb: DEFAULT_MAX_FILE_SIZE_MB,
            max_archive_depth: DEFAULT_MAX_ARCHIVE_DEPTH,
            max_archive_extract_mb: DEFAULT_MAX_ARCHIVE_EXTRACT_MB,
            heuristic_sensitivity: DEFAULT_HEURISTIC_SENSITIVITY,
            auto_quarantine_critical: false,
            realtime_hot_folders_enabled: false,
            canary_shield_enabled: false,
            behavior_shield_enabled: false,
            usb_shield_enabled: true,
            clipboard_guard_enabled: true,
            excluded_paths: Vec::new(),
            custom_canary_paths: Vec::new(),
            scheduled_scan_enabled: false,
            scheduled_scan_interval_days: DEFAULT_SCHEDULED_SCAN_INTERVAL_DAYS,
            scheduled_scan_hour: DEFAULT_SCHEDULED_SCAN_HOUR,
            pause_scheduled_on_battery: true,
            dnd_fullscreen_enabled: true,
            quarantine_max_days: DEFAULT_QUARANTINE_MAX_DAYS,
            quarantine_max_size_mb: DEFAULT_QUARANTINE_MAX_SIZE_MB,
            cloud_endpoint_url: "https://api.studio0808.dev/guard/v1/reputation".to_string(),
            update_manifest_url: "https://begin0808.github.io/studio0808-guard/guard/manifest.json"
                .to_string(),
            cloud_query_scripts: false,
            cloud_byok: CloudByokConfig::default(),
        }
    }
}

impl AppConfig {
    /// Returns a copy safe to send to (less privileged) IPC clients: BYOK API keys are
    /// replaced by [`crate::REDACTED_API_KEY_MARKER`].
    #[must_use]
    pub fn redacted_for_ipc(&self) -> Self {
        Self {
            cloud_byok: self.cloud_byok.redacted(),
            ..self.clone()
        }
    }

    /// Restores BYOK keys that an IPC client echoed back as redaction markers from
    /// the currently active configuration.
    pub fn restore_redacted_secrets(&mut self, previous: &Self) {
        self.cloud_byok.restore_redacted_from(&previous.cloud_byok);
    }

    /// Validates all fields against security and anti-DoS invariants.
    pub fn validate(&self) -> Result<(), S8Error> {
        if self.max_file_size_mb == 0 || self.max_file_size_mb > MAX_ALLOWED_FILE_SIZE_MB {
            return Err(S8Error::InvalidConfig(format!(
                "max_file_size_mb must be between 1 and {MAX_ALLOWED_FILE_SIZE_MB}, got {}",
                self.max_file_size_mb
            )));
        }

        if self.max_archive_depth == 0 || self.max_archive_depth > MAX_ALLOWED_ARCHIVE_DEPTH {
            return Err(S8Error::InvalidConfig(format!(
                "max_archive_depth must be between 1 and {MAX_ALLOWED_ARCHIVE_DEPTH}, got {}",
                self.max_archive_depth
            )));
        }

        if self.max_archive_extract_mb == 0
            || self.max_archive_extract_mb > MAX_ALLOWED_ARCHIVE_EXTRACT_MB
        {
            return Err(S8Error::InvalidConfig(format!(
                "max_archive_extract_mb must be between 1 and {MAX_ALLOWED_ARCHIVE_EXTRACT_MB}, got {}",
                self.max_archive_extract_mb
            )));
        }

        if !(MIN_HEURISTIC_SENSITIVITY..=MAX_HEURISTIC_SENSITIVITY)
            .contains(&self.heuristic_sensitivity)
        {
            return Err(S8Error::InvalidConfig(format!(
                "heuristic_sensitivity must be between {MIN_HEURISTIC_SENSITIVITY} and {MAX_HEURISTIC_SENSITIVITY}, got {}",
                self.heuristic_sensitivity
            )));
        }

        if !(MIN_SCHEDULED_SCAN_INTERVAL_DAYS..=MAX_SCHEDULED_SCAN_INTERVAL_DAYS)
            .contains(&self.scheduled_scan_interval_days)
        {
            return Err(S8Error::InvalidConfig(format!(
                "scheduled_scan_interval_days must be between {MIN_SCHEDULED_SCAN_INTERVAL_DAYS} and {MAX_SCHEDULED_SCAN_INTERVAL_DAYS}, got {}",
                self.scheduled_scan_interval_days
            )));
        }

        if self.scheduled_scan_hour > 23 {
            return Err(S8Error::InvalidConfig(format!(
                "scheduled_scan_hour must be between 0 and 23, got {}",
                self.scheduled_scan_hour
            )));
        }

        if self.quarantine_max_days > MAX_QUARANTINE_DAYS {
            return Err(S8Error::InvalidConfig(format!(
                "quarantine_max_days must be between 0 and {MAX_QUARANTINE_DAYS}, got {}",
                self.quarantine_max_days
            )));
        }

        if self.quarantine_max_size_mb > MAX_QUARANTINE_SIZE_MB {
            return Err(S8Error::InvalidConfig(format!(
                "quarantine_max_size_mb must be between 0 and {MAX_QUARANTINE_SIZE_MB}, got {}",
                self.quarantine_max_size_mb
            )));
        }

        if self.excluded_paths.len() > MAX_EXCLUDED_PATHS {
            return Err(S8Error::InvalidConfig(format!(
                "excluded_paths cannot exceed {MAX_EXCLUDED_PATHS} entries, got {}",
                self.excluded_paths.len()
            )));
        }
        for raw in &self.excluded_paths {
            validate_excluded_path(raw)?;
        }

        if self.custom_canary_paths.len() > MAX_CUSTOM_CANARY_PATHS {
            return Err(S8Error::InvalidConfig(format!(
                "custom_canary_paths cannot exceed {MAX_CUSTOM_CANARY_PATHS} entries, got {}",
                self.custom_canary_paths.len()
            )));
        }
        for raw in &self.custom_canary_paths {
            validate_excluded_path(raw)?;
        }

        if !self.offline_mode {
            validate_endpoint_url("cloud_endpoint_url", &self.cloud_endpoint_url)?;
            validate_endpoint_url("update_manifest_url", &self.update_manifest_url)?;
        }

        Ok(())
    }
}

fn validate_endpoint_url(field_name: &str, url: &str) -> Result<(), S8Error> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err(S8Error::InvalidConfig(format!(
            "{field_name} cannot be empty when offline_mode is false"
        )));
    }

    let is_https = trimmed.starts_with("https://");
    let is_local_http = trimmed.starts_with("http://127.0.0.1")
        || trimmed.starts_with("http://localhost")
        || trimmed.starts_with("http://[::1]");

    if !is_https && !is_local_http {
        return Err(S8Error::InvalidConfig(format!(
            "{field_name} must use https:// (or localhost http:// for local testing)"
        )));
    }

    Ok(())
}

fn validate_excluded_path(raw: &str) -> Result<(), S8Error> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 || trimmed.contains('\0') {
        return Err(S8Error::InvalidConfig(
            "excluded path must be a non-empty local path".to_string(),
        ));
    }
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return Err(S8Error::InvalidConfig(format!(
            "excluded path must not be a UNC or device path: {trimmed}"
        )));
    }
    // Reject path traversal segments.
    for seg in trimmed.split(['\\', '/']) {
        if seg == ".." {
            return Err(S8Error::InvalidConfig(format!(
                "excluded path must not contain '..' traversal: {trimmed}"
            )));
        }
    }
    let bytes = trimmed.as_bytes();
    let is_win_abs = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/');
    let is_unix_abs = trimmed.starts_with('/');
    if !is_win_abs && !is_unix_abs {
        return Err(S8Error::InvalidConfig(format!(
            "excluded path must be an absolute local path: {trimmed}"
        )));
    }
    // Refuse excluding an entire drive root (e.g. `C:\` or `/`) to prevent accidental total blindness.
    let without_trailing = trimmed.trim_end_matches(['\\', '/']);
    if without_trailing.is_empty() || (without_trailing.len() == 2 && bytes[1] == b':') {
        return Err(S8Error::InvalidConfig(format!(
            "cannot exclude an entire root drive: {trimmed}"
        )));
    }
    Ok(())
}
