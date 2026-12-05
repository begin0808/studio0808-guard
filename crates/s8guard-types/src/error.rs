// SPDX-License-Identifier: MPL-2.0

//! Unified error types for Studio0808 Guard.

use std::path::PathBuf;

use thiserror::Error;

/// Top-level error enum shared across all Studio0808 Guard crates.
#[derive(Debug, Error)]
pub enum S8Error {
    /// Underlying filesystem or OS I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// An operation was blocked because a path or one of its ancestors is an
    /// NTFS Reparse Point, junction, mount point, or symbolic link.
    #[error("reparse point or symlink blocked: {path}")]
    ReparsePointBlocked {
        /// The offending path that triggered the anti-LPE / anti-symlink guard.
        path: PathBuf,
    },

    /// The file is exclusively locked by another process (e.g. `pagefile.sys` or registry hives).
    #[error("file is locked by another process: {path}")]
    FileLocked {
        /// Path of the locked file that should be gracefully skipped (`SkippedLocked`).
        path: PathBuf,
    },

    /// The file exceeds the configured maximum scan size limit.
    #[error("file too large: {size_bytes} bytes exceeds limit of {max_bytes} bytes")]
    FileTooLarge {
        /// Actual size of the file in bytes.
        size_bytes: u64,
        /// Configured maximum allowed size in bytes.
        max_bytes: u64,
    },

    /// An archive violated depth, total extracted bytes, expansion ratio, or path traversal safety limits.
    #[error("archive bomb or unsafe archive detected: {reason}")]
    ArchiveBombDetected {
        /// Human-readable description of the violated archive limit.
        reason: String,
    },

    /// A cryptographic or code signature failed verification.
    #[error("invalid signature: {reason}")]
    SignatureInvalid {
        /// Detailed reason for signature verification failure.
        reason: String,
    },

    /// An incoming signature database or software update attempted to roll back to an older version.
    #[error("version rollback detected: incoming {incoming} is not newer than current {current}")]
    RollbackDetected {
        /// Currently installed database/bundle version.
        current: u64,
        /// Incoming candidate version that was rejected.
        incoming: u64,
    },

    /// A network operation was attempted while `offline_mode` is enabled.
    #[error("network operation blocked because offline_mode is enabled")]
    OfflineModeBlocked,

    /// Configuration validation error.
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    /// Local hash/quarantine database error.
    #[error("database error: {0}")]
    Database(String),

    /// Scanning or quarantine engine error.
    #[error("engine error: {0}")]
    Engine(String),

    /// Platform abstraction layer error.
    #[error("platform error: {0}")]
    Platform(String),

    /// Inter-process communication framing, serialization, or transport error.
    #[error("IPC error: {0}")]
    Ipc(String),
}
