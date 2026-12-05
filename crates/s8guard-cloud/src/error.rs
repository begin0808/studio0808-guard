// SPDX-License-Identifier: MPL-2.0

//! Local (pre-network) errors of the cloud reputation client.
//!
//! Network failures are never errors: they degrade gracefully into
//! [`crate::CloudVerdict::Unavailable`] so scans are never interrupted.

use s8guard_types::S8Error;
use thiserror::Error;

/// Errors raised locally before any network activity takes place.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CloudError {
    /// The query parameter is not a strict 64-character lowercase hex SHA-256 digest.
    /// The rejected input is intentionally NOT included (it might be a local path).
    #[error("rejected non-SHA-256 cloud query parameter: {reason}")]
    InvalidSha256 {
        /// Static description of the violated format rule.
        reason: &'static str,
    },

    /// The file type code is not one of the allowed coarse codes (`pe`, `script`).
    #[error("rejected unknown cloud file type code")]
    InvalidFileType,

    /// A batch query exceeded [`crate::MAX_BATCH_SIZE`] hashes.
    #[error("cloud batch query of {requested} hashes exceeds the limit of {max}")]
    BatchTooLarge {
        /// Number of hashes requested.
        requested: usize,
        /// Maximum allowed per batch.
        max: usize,
    },

    /// A client option (endpoint URL, timeout, ...) is invalid.
    #[error("invalid cloud client option: {0}")]
    InvalidOption(String),
}

impl From<CloudError> for S8Error {
    fn from(err: CloudError) -> Self {
        match err {
            CloudError::InvalidOption(msg) => S8Error::InvalidConfig(msg),
            other => S8Error::Engine(other.to_string()),
        }
    }
}
