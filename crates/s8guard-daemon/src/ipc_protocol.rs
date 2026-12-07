// SPDX-License-Identifier: MPL-2.0

//! Bounded NDJSON wire framing for `s8guard-daemon` <-> UI/CLI local IPC.
//!
//! Enforces the 1 MiB (`MAX_IPC_MESSAGE_BYTES`) memory-DoS ceiling at the async
//! stream layer using [`tokio::io::AsyncReadExt::take`] BEFORE any JSON parsing
//! or unbounded buffer growth can occur (`FC-07` Section 3).

use s8guard_types::{
    decode_ndjson, encode_ndjson, IpcEvent, IpcResponse, S8Error, MAX_IPC_MESSAGE_BYTES,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};

/// Default platform local IPC endpoint (`ARCHITECTURE.md` Section 7).
#[cfg(windows)]
pub const DEFAULT_IPC_ENDPOINT: &str = s8guard_pal_win::DEFAULT_IPC_PIPE_NAME;

/// Default platform local IPC endpoint on non-Windows hosts (`0600` Unix socket).
#[cfg(not(windows))]
pub const DEFAULT_IPC_ENDPOINT: &str = "/tmp/s8guard-ipc-v1.sock";

/// Shrink per-connection line scratch buffers back down when they exceed 64 KiB
/// so an isolated large message does not pin 1 MiB per idle client forever.
const SCRATCH_SHRINK_THRESHOLD: usize = 64 * 1024;

/// A single NDJSON frame sent from `s8guard-daemon` to a connected client.
///
/// Because [`IpcResponse`] and [`IpcEvent`] have 100% disjoint serde variant
/// tags, `#[serde(untagged)]` preserves the exact wire format produced by
/// [`IpcResponse::to_ndjson_line`] and [`IpcEvent::to_ndjson_line`] with zero
/// wrapper overhead.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ServerMessage {
    Response(IpcResponse),
    Event(IpcEvent),
}

impl ServerMessage {
    /// Encodes this message as a single newline-terminated NDJSON line (`<= 1 MiB`).
    pub fn to_ndjson_line(&self) -> Result<String, S8Error> {
        encode_ndjson(self)
    }

    /// Decodes a single NDJSON line into either an [`IpcResponse`] or [`IpcEvent`].
    pub fn from_ndjson_line(line: &str) -> Result<Self, S8Error> {
        decode_ndjson(line)
    }
}

/// Outcome of reading a single bounded NDJSON frame from an async buffered stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadLineOutcome {
    /// Successfully read a single UTF-8 line within `MAX_IPC_MESSAGE_BYTES`.
    Line(String),
    /// The peer sent more than `MAX_IPC_MESSAGE_BYTES` without a newline delimiter.
    Oversized,
    /// The peer closed the connection cleanly.
    Eof,
}

/// Reads one newline-delimited frame from `reader` without ever buffering more
/// than `MAX_IPC_MESSAGE_BYTES + 1` bytes in RAM.
///
/// Uses `AsyncReadExt::take((MAX_IPC_MESSAGE_BYTES + 1) as u64)` combined with
/// `AsyncBufReadExt::read_until(b'\n', ...)`, directly defending against
/// infinite-line / no-newline OOM DoS attacks.
pub async fn read_bounded_ndjson_line<R>(
    reader: &mut R,
    scratch: &mut Vec<u8>,
) -> Result<ReadLineOutcome, S8Error>
where
    R: AsyncBufRead + Unpin,
{
    scratch.clear();
    if scratch.capacity() > SCRATCH_SHRINK_THRESHOLD {
        scratch.shrink_to(0);
    }

    let limit = (MAX_IPC_MESSAGE_BYTES as u64).saturating_add(1);
    let bytes_read = reader
        .take(limit)
        .read_until(b'\n', scratch)
        .await
        .map_err(S8Error::Io)?;

    if bytes_read == 0 {
        return Ok(ReadLineOutcome::Eof);
    }

    if scratch.len() > MAX_IPC_MESSAGE_BYTES {
        scratch.clear();
        scratch.shrink_to(0);
        return Ok(ReadLineOutcome::Oversized);
    }

    let text = std::str::from_utf8(scratch)
        .map_err(|err| S8Error::Ipc(format!("IPC frame is not valid UTF-8: {err}")))?
        .to_owned();

    Ok(ReadLineOutcome::Line(text))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use chrono::Utc;
    use s8guard_types::{
        AppConfig, DaemonStatus, DetectionSource, FileScanReport, QuarantineEntry, ScanSummary,
        ScanType, ScanVerdict, ThreatSeverity,
    };
    use tokio::io::BufReader;
    use uuid::Uuid;

    use super::*;

    #[test]
    fn server_message_round_trips_all_responses_and_events_unambiguously() {
        let now = Utc::now();
        let id = Uuid::new_v4();

        let responses = vec![
            IpcResponse::Status(DaemonStatus {
                version: "0.1.0".to_string(),
                db_version: 2026120401,
                offline_mode: true,
                active_scan_jobs: 1,
                realtime_shield_active: false,
                canary_shield_active: false,
                usb_shield_active: false,
                uptime_seconds: 42,
                host_on_battery: false,
                host_fullscreen_busy: false,
                realtime_paused_until: None,
                last_scheduled_scan_at: None,
            }),
            IpcResponse::ScanStarted { job_id: id },
            IpcResponse::ScanCancelled {
                job_id: id,
                cancelled: true,
            },
            IpcResponse::QuarantineList { entries: vec![] },
            IpcResponse::Quarantined {
                entry: QuarantineEntry {
                    id,
                    original_path: PathBuf::from(r"C:\tmp\a.bin"),
                    sha256: "a".repeat(64),
                    threat_name: "Test.Sample".to_string(),
                    quarantined_at: now,
                    original_size_bytes: 12,
                },
            },
            IpcResponse::Restored {
                id,
                restored_path: PathBuf::from(r"C:\tmp\a.bin"),
            },
            IpcResponse::Deleted { id },
            IpcResponse::UpdateResult {
                updated: true,
                current_db_version: 2026120402,
                message: "ok".to_string(),
            },
            IpcResponse::Config(AppConfig::default()),
            IpcResponse::ScanHistory { entries: vec![] },
            IpcResponse::QuarantinePruned {
                removed_count: 2,
                reclaimed_bytes: 4096,
            },
            IpcResponse::AppUpdateDownloaded {
                version: "1.7.0".to_string(),
                installer_path: PathBuf::from(r"C:\tmp\Studio0808.Guard_1.7.0_x64-setup.exe"),
                sha256: "c".repeat(64),
                size_bytes: 18_000_000,
            },
            IpcResponse::ProcessMemoryScan(s8guard_types::MemoryScanSummary {
                scanned_processes: 10,
                skipped_processes: 5,
                scanned_regions: 24,
                scanned_bytes: 65_536,
                duration_ms: 120,
                findings: vec![],
            }),
            IpcResponse::NetworkAudit(s8guard_types::NetworkAuditSummary {
                total_connections: 4,
                flagged_count: 0,
                c2_intel_count: 250,
                domain_intel_count: 1000,
                c2_intel_updated_at: Some(now),
                duration_ms: 15,
                connections: vec![],
            }),
            IpcResponse::ProcessAudit(s8guard_types::ProcessAuditSummary {
                total_processes: 120,
                verified_system_processes: 40,
                skipped_protected: 10,
                flagged_count: 0,
                duration_ms: 30,
                findings: vec![],
            }),
            IpcResponse::HostsAudit(s8guard_types::HostsAuditSummary {
                hosts_path: PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts"),
                total_entries: 0,
                flagged_count: 0,
                dns_servers: vec!["1.1.1.1".to_string()],
                suspicious_dns_servers: vec![],
                domain_intel_count: 1000,
                duration_ms: 8,
                entries: vec![],
            }),
            IpcResponse::HostsReset {
                backup_path: PathBuf::from(r"C:\tmp\hosts.bak"),
            },
            IpcResponse::RemovableDrives {
                drives: vec![PathBuf::from(r"E:\")],
            },
            IpcResponse::UsbRescued(s8guard_types::UsbRescueSummary {
                drive_root: PathBuf::from(r"E:\"),
                unhidden_folders: 2,
                unhidden_files: 1,
                quarantined_lures: 1,
                detected_lures: 1,
                failed_lures: 0,
                failed_lure_paths: vec![],
                skipped_system: 1,
                duration_ms: 14,
                rescued_names: vec!["Homework".to_string()],
            }),
            IpcResponse::PostureFixed {
                check_id: "explorer_extensions".to_string(),
                message_zh: "已開啟顯示副檔名".to_string(),
                message_en: "Enabled file extensions".to_string(),
            },
            IpcResponse::ClipboardInspection(s8guard_types::ClipboardInspectionResult {
                threat_detected: false,
                threat_type: None,
                risk_level: "safe".to_string(),
                reason_zh: None,
                reason_en: None,
                snippet_preview: None,
            }),
            IpcResponse::FileAuthenticity(s8guard_types::FileAuthenticityReport {
                path: PathBuf::from(r"C:\tmp\app.exe"),
                file_name: "app.exe".to_string(),
                size_bytes: 1024,
                sha256: "d".repeat(64),
                signer_status: "unsigned".to_string(),
                signer_subject: None,
                scan_verdict: ScanVerdict::Clean,
                duration_ms: 5,
            }),
            IpcResponse::SafeCleanup(s8guard_types::SafeCleanupSummary {
                executed: false,
                total_files: 12,
                total_bytes: 4096,
                skipped_locked: 1,
                duration_ms: 8,
                categories: vec![s8guard_types::SafeCleanupCategory {
                    id: "windows_temp".to_string(),
                    label_zh: "暫存檔".to_string(),
                    label_en: "Temp".to_string(),
                    file_count: 12,
                    total_bytes: 4096,
                    skipped_locked: 1,
                }],
            }),
            IpcResponse::SecurityPosture(s8guard_types::SecurityPostureReport {
                score: 95,
                grade: "A".to_string(),
                checked_at: now,
                checks: vec![],
            }),
            IpcResponse::Ack,
            IpcResponse::Error {
                message: "boom".to_string(),
            },
        ];

        for resp in responses {
            let wire = resp.to_ndjson_line().expect("encode IpcResponse");
            let parsed = ServerMessage::from_ndjson_line(&wire).expect("decode ServerMessage");
            assert_eq!(parsed, ServerMessage::Response(resp));
        }

        let events = vec![
            IpcEvent::ScanProgress {
                job_id: id,
                scanned_files: 5,
                threats_found: 1,
                current_path: PathBuf::from(r"C:\tmp\f.bin"),
            },
            IpcEvent::ThreatDetected {
                job_id: Some(id),
                report: FileScanReport {
                    path: PathBuf::from(r"C:\tmp\f.bin"),
                    size_bytes: 68,
                    sha256: Some("b".repeat(64)),
                    duration_ms: 1,
                    verdict: ScanVerdict::Malicious {
                        threat_name: "Test.Malware".to_string(),
                        severity: ThreatSeverity::High,
                        source: DetectionSource::HashExact,
                    },
                },
            },
            IpcEvent::ScanCompleted {
                summary: ScanSummary {
                    job_id: id,
                    scan_type: ScanType::Custom,
                    scanned_files: 5,
                    threats_found: 1,
                    suspicious_found: 0,
                    skipped_files: 0,
                    errors: 0,
                    duration_ms: 10,
                    cancelled: false,
                    completed_at: now,
                },
            },
            IpcEvent::ShieldAlert {
                shield_type: "canary".to_string(),
                path: PathBuf::from(r"C:\tmp\decoy.txt"),
                pid: Some(1234),
                action_taken: "suspended".to_string(),
            },
            IpcEvent::UpdateStatus {
                in_progress: false,
                current_db_version: 2026120401,
                latest_db_version: Some(2026120402),
                message: "done".to_string(),
            },
        ];

        for ev in events {
            let wire = ev.to_ndjson_line().expect("encode IpcEvent");
            let parsed = ServerMessage::from_ndjson_line(&wire).expect("decode ServerMessage");
            assert_eq!(parsed, ServerMessage::Event(ev));
        }
    }

    #[tokio::test]
    async fn bounded_reader_caps_oversized_payload_without_oom() {
        let mut huge = vec![b'A'; MAX_IPC_MESSAGE_BYTES + 128 * 1024];
        huge.push(b'\n');

        let mut reader = BufReader::new(huge.as_slice());
        let mut scratch = Vec::new();
        let outcome = read_bounded_ndjson_line(&mut reader, &mut scratch)
            .await
            .expect("bounded read should not IO error");
        assert_eq!(outcome, ReadLineOutcome::Oversized);
        assert!(scratch.is_empty());
    }
}
