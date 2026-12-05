// SPDX-License-Identifier: MPL-2.0

//! Encrypted quarantine vault metadata structures.

use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Metadata record describing a file stored in the encrypted quarantine vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: Uuid,
    pub original_path: PathBuf,
    pub sha256: String,
    pub threat_name: String,
    pub quarantined_at: DateTime<Utc>,
    pub original_size_bytes: u64,
}
