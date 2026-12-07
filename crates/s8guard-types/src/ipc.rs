// SPDX-License-Identifier: MPL-2.0

//! Local IPC protocol contracts (NDJSON) with strict 1 MiB message size enforcement.

use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    AppConfig, FileScanReport, QuarantineEntry, S8Error, ScanSummary, ScanType, ScanVerdict,
    ThreatSeverity,
};

/// Hard maximum size in bytes for a single IPC NDJSON message (1 MiB) to prevent memory DoS.
pub const MAX_IPC_MESSAGE_BYTES: usize = 1_048_576;

/// Canonical IPC error message returned when a payload exceeds `MAX_IPC_MESSAGE_BYTES`.
pub const IPC_PAYLOAD_LIMIT_ERROR: &str = "payload exceeds 1MB limit";

/// Snapshot of daemon health and protection status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub version: String,
    pub db_version: u64,
    pub offline_mode: bool,
    pub active_scan_jobs: u32,
    pub realtime_shield_active: bool,
    pub canary_shield_active: bool,
    #[serde(default)]
    pub usb_shield_active: bool,
    #[serde(default)]
    pub host_on_battery: bool,
    #[serde(default)]
    pub host_fullscreen_busy: bool,
    #[serde(default)]
    pub realtime_paused_until: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_scheduled_scan_at: Option<DateTime<Utc>>,
    pub uptime_seconds: u64,
}

/// Single in-memory fileless malware hit discovered during a live process memory scan (`v1.7.0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryScanFinding {
    pub pid: u32,
    pub process_name: String,
    pub image_path: Option<PathBuf>,
    pub region_base: u64,
    pub region_size: u64,
    pub threat_name: String,
    pub severity: ThreatSeverity,
    pub rule_name: String,
}

/// Summary of an on-demand live process memory YARA-X scan (`v1.7.0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryScanSummary {
    pub scanned_processes: u32,
    pub skipped_processes: u32,
    pub scanned_regions: u32,
    pub scanned_bytes: u64,
    pub duration_ms: u64,
    pub findings: Vec<MemoryScanFinding>,
}

/// A process currently suspended by the ransomware canary or behavior shield,
/// awaiting explicit user disposition via IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrozenProcessInfo {
    pub pid: u32,
    pub image_name: String,
    pub image_path: PathBuf,
    pub canary_path: PathBuf,
    pub frozen_at: DateTime<Utc>,
}

/// Risk and scan verdict for a single Windows startup persistence entry
/// (Registry Run/RunOnce, Startup folders, or Scheduled Tasks).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupAuditItem {
    pub source: String,
    pub name: String,
    pub command: String,
    pub resolved_path: Option<PathBuf>,
    pub suspicious_reason: Option<String>,
    pub scan_verdict: Option<ScanVerdict>,
}

/// Active outbound TCP connection owned by a running process, annotated with
/// C2 threat-intel and LOLBin outbound risk assessment (`v1.8.0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkConnectionItem {
    pub pid: u32,
    pub process_name: String,
    pub image_path: Option<PathBuf>,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: String,
    pub risk_level: String,
    pub risk_reason: Option<String>,
}

/// Summary returned by an on-demand active outbound network & C2 audit (`v1.8.0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkAuditSummary {
    pub total_connections: u32,
    pub flagged_count: u32,
    pub c2_intel_count: u32,
    #[serde(default)]
    pub domain_intel_count: u32,
    pub c2_intel_updated_at: Option<DateTime<Utc>>,
    pub duration_ms: u64,
    pub connections: Vec<NetworkConnectionItem>,
}

/// Single masquerading or typo-squatting Windows process finding (`v1.9.0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessMasqueradeItem {
    pub pid: u32,
    pub process_name: String,
    pub image_path: Option<PathBuf>,
    pub expected_location: String,
    pub signer_status: String,
    pub risk_level: String,
    pub reason_zh: String,
    pub reason_en: String,
}

/// Summary returned by an on-demand Windows process masquerading audit (`v1.9.0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessAuditSummary {
    pub total_processes: u32,
    pub verified_system_processes: u32,
    pub skipped_protected: u32,
    pub flagged_count: u32,
    pub duration_ms: u64,
    pub findings: Vec<ProcessMasqueradeItem>,
}

/// Single parsed entry from Windows `hosts` file with risk assessment (`v1.9.0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostsEntryItem {
    pub line_number: u32,
    pub ip: String,
    pub hostname: String,
    pub risk_level: String,
    pub reason_zh: Option<String>,
    pub reason_en: Option<String>,
}

/// Summary returned by an on-demand Windows `hosts` & DNS hijack audit (`v1.9.0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostsAuditSummary {
    pub hosts_path: PathBuf,
    pub total_entries: u32,
    pub flagged_count: u32,
    pub dns_servers: Vec<String>,
    pub suspicious_dns_servers: Vec<String>,
    pub domain_intel_count: u32,
    pub duration_ms: u64,
    pub entries: Vec<HostsEntryItem>,
}

/// Summary returned by one-click removable USB hidden-folder rescue (`v1.10.0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbRescueSummary {
    pub drive_root: PathBuf,
    pub unhidden_folders: u32,
    pub unhidden_files: u32,
    pub quarantined_lures: u32,
    #[serde(default)]
    pub detected_lures: u32,
    #[serde(default)]
    pub failed_lures: u32,
    #[serde(default)]
    pub failed_lure_paths: Vec<String>,
    pub skipped_system: u32,
    pub duration_ms: u64,
    pub rescued_names: Vec<String>,
}

/// Result of inspecting the Windows clipboard for ClickFix malicious commands (`v1.10.0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardInspectionResult {
    pub threat_detected: bool,
    pub threat_type: Option<String>,
    pub risk_level: String,
    pub reason_zh: Option<String>,
    pub reason_en: Option<String>,
    pub snippet_preview: Option<String>,
}

/// Combined SHA-256, offline Authenticode signature, and scan verdict report (`v1.10.0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileAuthenticityReport {
    pub path: PathBuf,
    pub file_name: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub signer_status: String,
    pub signer_subject: Option<String>,
    pub scan_verdict: ScanVerdict,
    pub duration_ms: u64,
}

/// Single cleanable cache category for safe temp/browser cache cleanup (`v1.10.0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeCleanupCategory {
    pub id: String,
    pub label_zh: String,
    pub label_en: String,
    pub file_count: u64,
    pub total_bytes: u64,
    pub skipped_locked: u64,
}

/// Dry-run preview or executed cleanup summary (`v1.10.0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeCleanupSummary {
    pub executed: bool,
    pub total_files: u64,
    pub total_bytes: u64,
    pub skipped_locked: u64,
    pub duration_ms: u64,
    pub categories: Vec<SafeCleanupCategory>,
}

/// Single Windows host security posture check contributing to the 0–100 health score (`v1.8.0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityPostureCheck {
    pub id: String,
    pub status: String,
    pub score: u8,
    pub max_score: u8,
    pub detail_zh: String,
    pub detail_en: String,
    pub remediation_zh: Option<String>,
    pub remediation_en: Option<String>,
    #[serde(default)]
    pub fixable: bool,
}

/// Complete Windows host security posture assessment (0–100 score + letter grade, `v1.8.0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityPostureReport {
    pub score: u8,
    pub grade: String,
    pub checked_at: DateTime<Utc>,
    pub checks: Vec<SecurityPostureCheck>,
}

/// Request sent from UI or CLI to `s8guard-daemon`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpcRequest {
    GetStatus,
    StartScan {
        paths: Vec<PathBuf>,
        scan_type: ScanType,
    },
    CancelScan {
        job_id: Uuid,
    },
    ListQuarantine,
    QuarantineFile {
        path: PathBuf,
        threat_name: String,
    },
    RestoreQuarantine {
        id: Uuid,
    },
    RestoreAndExcludeQuarantine {
        id: Uuid,
    },
    DeleteQuarantine {
        id: Uuid,
    },
    CheckAndApplyUpdates,
    ApplyOfflineUpdate {
        bundle_dir: PathBuf,
    },
    CheckAppUpdate,
    DownloadAppUpdate {
        version: String,
    },
    ScanProcessMemory,
    PauseRealtime {
        minutes: u32,
    },
    ResumeRealtime,
    ListFrozenProcesses,
    ResumeFrozenProcess {
        pid: u32,
    },
    TerminateFrozenProcess {
        pid: u32,
        quarantine_image: bool,
    },
    AuditStartupItems,
    AuditNetworkConnections,
    AuditSecurityPosture,
    AuditProcessMasquerading,
    AuditHostsAndDns,
    ResetHostsFile,
    ListRemovableDrives,
    RescueUsbDrive {
        drive_root: PathBuf,
    },
    ApplyPostureFix {
        check_id: String,
    },
    InspectClipboard,
    ClearClipboard,
    InspectFileAuthenticity {
        path: PathBuf,
    },
    ScanSafeCleanup,
    RunSafeCleanup,
    ListScanHistory {
        limit: u32,
    },
    ClearScanHistory,
    PruneQuarantine,
    GetConfig,
    UpdateConfig {
        config: AppConfig,
    },
}

/// Direct response returned by `s8guard-daemon` for an `IpcRequest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpcResponse {
    Status(DaemonStatus),
    ScanStarted {
        job_id: Uuid,
    },
    ScanCancelled {
        job_id: Uuid,
        cancelled: bool,
    },
    QuarantineList {
        entries: Vec<QuarantineEntry>,
    },
    Quarantined {
        entry: QuarantineEntry,
    },
    Restored {
        id: Uuid,
        restored_path: PathBuf,
    },
    Deleted {
        id: Uuid,
    },
    UpdateResult {
        updated: bool,
        current_db_version: u64,
        message: String,
    },
    AppUpdateInfo {
        current_version: String,
        latest_version: String,
        update_available: bool,
        release_url: String,
    },
    AppUpdateDownloaded {
        version: String,
        installer_path: PathBuf,
        sha256: String,
        size_bytes: u64,
    },
    ProcessMemoryScan(MemoryScanSummary),
    FrozenProcesses {
        processes: Vec<FrozenProcessInfo>,
    },
    FrozenProcessResolved {
        pid: u32,
        action: String,
        quarantined: bool,
    },
    StartupAudit {
        items: Vec<StartupAuditItem>,
    },
    NetworkAudit(NetworkAuditSummary),
    SecurityPosture(SecurityPostureReport),
    ProcessAudit(ProcessAuditSummary),
    HostsAudit(HostsAuditSummary),
    HostsReset {
        backup_path: PathBuf,
    },
    RemovableDrives {
        drives: Vec<PathBuf>,
    },
    UsbRescued(UsbRescueSummary),
    PostureFixed {
        check_id: String,
        message_zh: String,
        message_en: String,
    },
    ClipboardInspection(ClipboardInspectionResult),
    FileAuthenticity(FileAuthenticityReport),
    SafeCleanup(SafeCleanupSummary),
    ScanHistory {
        entries: Vec<ScanSummary>,
    },
    QuarantinePruned {
        removed_count: u64,
        reclaimed_bytes: u64,
    },
    Config(AppConfig),
    Ack,
    Error {
        message: String,
    },
}

/// Asynchronous push event emitted by `s8guard-daemon` to subscribed clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpcEvent {
    ScanProgress {
        job_id: Uuid,
        scanned_files: u64,
        threats_found: u64,
        current_path: PathBuf,
    },
    ThreatDetected {
        job_id: Option<Uuid>,
        report: FileScanReport,
    },
    ScanCompleted {
        summary: ScanSummary,
    },
    ShieldAlert {
        shield_type: String,
        path: PathBuf,
        pid: Option<u32>,
        action_taken: String,
    },
    UpdateStatus {
        in_progress: bool,
        current_db_version: u64,
        latest_db_version: Option<u64>,
        message: String,
    },
}

/// Encodes an IPC message into a single newline-terminated NDJSON string,
/// enforcing the 1 MiB message size ceiling.
pub fn encode_ndjson<T: Serialize>(message: &T) -> Result<String, S8Error> {
    let mut json = serde_json::to_string(message).map_err(|err| S8Error::Ipc(err.to_string()))?;

    // Check serialized length including the trailing newline delimiter.
    if json.len().saturating_add(1) > MAX_IPC_MESSAGE_BYTES {
        return Err(S8Error::Ipc(IPC_PAYLOAD_LIMIT_ERROR.to_string()));
    }

    json.push('\n');
    Ok(json)
}

/// Decodes a single NDJSON line into an IPC message.
///
/// Enforces the 1 MiB payload size limit **before** parsing JSON to prevent
/// memory exhaustion DoS attacks.
pub fn decode_ndjson<T: DeserializeOwned>(line: &str) -> Result<T, S8Error> {
    if line.len() > MAX_IPC_MESSAGE_BYTES {
        return Err(S8Error::Ipc(IPC_PAYLOAD_LIMIT_ERROR.to_string()));
    }

    let trimmed = line.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return Err(S8Error::Ipc("empty IPC payload".to_string()));
    }
    if trimmed.contains('\n') {
        return Err(S8Error::Ipc(
            "NDJSON payload must not contain embedded newlines".to_string(),
        ));
    }

    serde_json::from_str(trimmed).map_err(|err| S8Error::Ipc(err.to_string()))
}

impl IpcRequest {
    /// Serializes this request as a single NDJSON line.
    pub fn to_ndjson_line(&self) -> Result<String, S8Error> {
        encode_ndjson(self)
    }

    /// Deserializes an `IpcRequest` from a single NDJSON line, enforcing the 1 MiB cap.
    pub fn from_ndjson_line(line: &str) -> Result<Self, S8Error> {
        decode_ndjson(line)
    }
}

impl IpcResponse {
    /// Serializes this response as a single NDJSON line.
    pub fn to_ndjson_line(&self) -> Result<String, S8Error> {
        encode_ndjson(self)
    }

    /// Deserializes an `IpcResponse` from a single NDJSON line, enforcing the 1 MiB cap.
    pub fn from_ndjson_line(line: &str) -> Result<Self, S8Error> {
        decode_ndjson(line)
    }
}

impl IpcEvent {
    /// Serializes this event as a single NDJSON line.
    pub fn to_ndjson_line(&self) -> Result<String, S8Error> {
        encode_ndjson(self)
    }

    /// Deserializes an `IpcEvent` from a single NDJSON line, enforcing the 1 MiB cap.
    pub fn from_ndjson_line(line: &str) -> Result<Self, S8Error> {
        decode_ndjson(line)
    }
}
