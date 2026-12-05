// SPDX-License-Identifier: MPL-2.0

//! Scan verdicts, detection sources, and report data models.

use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Severity level assigned to a confirmed threat detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ThreatSeverity {
    Low,
    Medium,
    High,
    Critical,
}

/// Engine stage or shield that produced a malicious detection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DetectionSource {
    /// Matched a known malicious SHA-256 hash.
    HashExact,
    /// Matched a compiled YARA-X rule.
    YaraRule { rule_name: String },
    /// Exceeded static PE/script heuristic risk threshold.
    Heuristic { score: u8, reasons: Vec<String> },
    /// Flagged as malicious by the cloud SHA-256 reputation service.
    CloudReputation,
    /// Triggered by a ransomware canary trap file modification.
    CanaryRansomwareTrap,
    /// Triggered by suspicious process behavior telemetry.
    BehavioralEtw,
}

/// Outcome of scanning a single file through the scan funnel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanVerdict {
    Clean,
    WhitelistedTrustedSigner {
        signer: String,
    },
    WhitelistedCloudKillSwitch,
    Malicious {
        threat_name: String,
        severity: ThreatSeverity,
        source: DetectionSource,
    },
    Suspicious {
        threat_name: String,
        score: u8,
        reasons: Vec<String>,
    },
    SkippedTooLarge {
        size_bytes: u64,
    },
    SkippedLocked,
    SkippedReparsePoint,
    Error {
        message: String,
    },
}

/// Complete report produced for a single scanned file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileScanReport {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub sha256: Option<String>,
    pub duration_ms: u64,
    pub verdict: ScanVerdict,
}

/// Scope of a scan job requested by the UI or CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanType {
    Quick,
    Full,
    Custom,
}

/// Aggregate summary emitted when a scan job completes or is cancelled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanSummary {
    pub job_id: Uuid,
    pub scan_type: ScanType,
    pub scanned_files: u64,
    pub threats_found: u64,
    pub suspicious_found: u64,
    pub skipped_files: u64,
    pub errors: u64,
    pub duration_ms: u64,
    pub cancelled: bool,
    pub completed_at: DateTime<Utc>,
}
