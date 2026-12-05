// SPDX-License-Identifier: MPL-2.0

//! Zeroizing, `Debug`-masked secret types for optional BYOK (Bring-Your-Own-Key)
//! cloud reputation providers (FC-11).
//!
//! - The plaintext is held in [`zeroize::Zeroizing`] memory that is wiped on drop.
//! - `Debug` never prints the secret (safe for `tracing` / `{:?}` of `AppConfig`).
//! - Keys are restricted to printable, non-whitespace ASCII (`0x21..=0x7E`) and at most
//!   [`MAX_API_KEY_LEN`] bytes, which rules out HTTP header injection (`\r\n`) and
//!   accidental pasting of multi-line content.
//! - `Serialize` writes the plaintext ONLY so the daemon can persist it to its
//!   DACL-restricted `config.json`. The daemon replaces it with
//!   [`REDACTED_API_KEY_MARKER`] before sending configuration over IPC
//!   (see [`crate::AppConfig::redacted_for_ipc`]).

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::S8Error;

/// Maximum accepted API key length in bytes.
pub const MAX_API_KEY_LEN: usize = 256;

/// Placeholder sent over IPC instead of a configured API key. When a client echoes it
/// back in `UpdateConfig`, the daemon keeps the previously stored key unchanged.
pub const REDACTED_API_KEY_MARKER: &str = "__S8GUARD_REDACTED_API_KEY__";

/// Zeroize-on-drop, `Debug`-masked API key for an optional third-party provider.
#[derive(Clone, PartialEq, Eq)]
pub struct ApiKey(Zeroizing<String>);

impl ApiKey {
    /// Validates and wraps a provider API key.
    ///
    /// Leading/trailing whitespace is trimmed. Errors never echo the key material.
    pub fn new(raw: &str) -> Result<Self, S8Error> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(S8Error::InvalidConfig(
                "API key cannot be empty".to_string(),
            ));
        }
        if trimmed.len() > MAX_API_KEY_LEN {
            return Err(S8Error::InvalidConfig(format!(
                "API key exceeds {MAX_API_KEY_LEN} bytes"
            )));
        }
        if !trimmed.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(S8Error::InvalidConfig(
                "API key must contain only printable non-whitespace ASCII characters".to_string(),
            ));
        }
        Ok(Self(Zeroizing::new(trimmed.to_string())))
    }

    /// Returns the IPC redaction placeholder key.
    #[must_use]
    pub fn redacted_marker() -> Self {
        Self(Zeroizing::new(REDACTED_API_KEY_MARKER.to_string()))
    }

    /// Returns `true` if this value is the IPC redaction placeholder (not a real key).
    #[must_use]
    pub fn is_redacted_marker(&self) -> bool {
        self.0.as_str() == REDACTED_API_KEY_MARKER
    }

    /// Exposes the plaintext key. Only call this when building the outbound request
    /// header for the key's own provider.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_redacted_marker() {
            f.write_str("ApiKey(<redacted-placeholder>)")
        } else {
            f.write_str("ApiKey(<redacted>)")
        }
    }
}

impl Serialize for ApiKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.0.as_str())
    }
}

impl<'de> Deserialize<'de> for ApiKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = Zeroizing::new(String::deserialize(deserializer)?);
        Self::new(raw.as_str()).map_err(serde::de::Error::custom)
    }
}

/// Deserializes an optional API key, treating `null`, `""` or whitespace-only strings
/// as "not configured" so a UI can clear a key by sending an empty string.
pub(crate) fn deserialize_optional_api_key<'de, D>(
    deserializer: D,
) -> Result<Option<ApiKey>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw: Option<Zeroizing<String>> =
        Option::<String>::deserialize(deserializer)?.map(Zeroizing::new);
    match raw {
        None => Ok(None),
        Some(s) if s.trim().is_empty() => Ok(None),
        Some(s) => ApiKey::new(s.as_str())
            .map(Some)
            .map_err(serde::de::Error::custom),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_prints_key_material() {
        let key = ApiKey::new("  vt-SECRET-123  ").expect("valid key");
        assert_eq!(key.expose_secret(), "vt-SECRET-123");
        let dbg = format!("{key:?}");
        assert!(!dbg.contains("SECRET"));
        assert!(dbg.contains("redacted"));
    }

    #[test]
    fn rejects_header_injection_and_oversized_keys() {
        assert!(ApiKey::new("abc\r\nX-Evil: 1").is_err());
        assert!(ApiKey::new("has space").is_err());
        assert!(ApiKey::new("").is_err());
        assert!(ApiKey::new(&"a".repeat(MAX_API_KEY_LEN + 1)).is_err());
        assert!(ApiKey::new("ключ").is_err());
        let err = ApiKey::new("secret value").expect_err("space rejected");
        assert!(!err.to_string().contains("secret value"));
    }

    #[test]
    fn redacted_marker_roundtrip() {
        let marker = ApiKey::redacted_marker();
        assert!(marker.is_redacted_marker());
        assert!(!ApiKey::new("real").expect("key").is_redacted_marker());
    }
}
