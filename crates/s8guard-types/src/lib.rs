// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo)
)]

//! Shared data models, configuration, error types, and IPC protocol contracts
//! for Studio0808 Guard (`s8guard`).

pub mod config;
pub mod error;
pub mod ipc;
pub mod quarantine;
pub mod scan;
pub mod secret;

pub use config::{
    AppConfig, CloudByokConfig, DEFAULT_HEURISTIC_SENSITIVITY, DEFAULT_MAX_ARCHIVE_DEPTH,
    DEFAULT_MAX_ARCHIVE_EXTRACT_MB, DEFAULT_MAX_FILE_SIZE_MB, DEFAULT_QUARANTINE_MAX_DAYS,
    DEFAULT_QUARANTINE_MAX_SIZE_MB, DEFAULT_SCHEDULED_SCAN_HOUR,
    DEFAULT_SCHEDULED_SCAN_INTERVAL_DAYS, MAX_ALLOWED_ARCHIVE_DEPTH,
    MAX_ALLOWED_ARCHIVE_EXTRACT_MB, MAX_ALLOWED_FILE_SIZE_MB, MAX_CUSTOM_CANARY_PATHS,
    MAX_EXCLUDED_PATHS, MAX_HEURISTIC_SENSITIVITY, MAX_QUARANTINE_DAYS, MAX_QUARANTINE_SIZE_MB,
    MAX_SCHEDULED_SCAN_INTERVAL_DAYS, MIN_HEURISTIC_SENSITIVITY, MIN_SCHEDULED_SCAN_INTERVAL_DAYS,
};
pub use error::S8Error;
pub use ipc::{
    decode_ndjson, encode_ndjson, ClipboardInspectionResult, DaemonStatus, FileAuthenticityReport,
    FrozenProcessInfo, HostsAuditSummary, HostsEntryItem, IpcEvent, IpcRequest, IpcResponse,
    MemoryScanFinding, MemoryScanSummary, NetworkAuditSummary, NetworkConnectionItem,
    ProcessAuditSummary, ProcessMasqueradeItem, SafeCleanupCategory, SafeCleanupSummary,
    SecurityPostureCheck, SecurityPostureReport, StartupAuditItem, UsbRescueSummary,
    IPC_PAYLOAD_LIMIT_ERROR, MAX_IPC_MESSAGE_BYTES,
};
pub use quarantine::QuarantineEntry;
pub use scan::{
    DetectionSource, FileScanReport, ScanSummary, ScanType, ScanVerdict, ThreatSeverity,
};
pub use secret::{ApiKey, MAX_API_KEY_LEN, REDACTED_API_KEY_MARKER};

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use chrono::Utc;
    use uuid::Uuid;

    use super::*;

    #[test]
    fn default_config_is_valid() {
        let cfg = AppConfig::default();
        assert!(!cfg.offline_mode);
        assert_eq!(cfg.max_file_size_mb, 256);
        assert_eq!(cfg.max_archive_depth, 5);
        assert_eq!(cfg.max_archive_extract_mb, 512);
        assert_eq!(cfg.heuristic_sensitivity, 2);
        assert!(!cfg.behavior_shield_enabled);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn legacy_config_json_without_behavior_shield_deserializes_cleanly() {
        let legacy_json = r#"{
            "offline_mode": true,
            "max_file_size_mb": 256,
            "max_archive_depth": 5,
            "max_archive_extract_mb": 512,
            "heuristic_sensitivity": 2,
            "auto_quarantine_critical": false,
            "realtime_hot_folders_enabled": true,
            "canary_shield_enabled": true,
            "cloud_endpoint_url": "https://api.studio0808.dev/guard/v1/reputation",
            "update_manifest_url": "https://updates.studio0808.dev/guard/manifest.json"
        }"#;
        let parsed: AppConfig =
            serde_json::from_str(legacy_json).expect("legacy AppConfig JSON must deserialize");
        assert!(parsed.offline_mode);
        assert!(parsed.realtime_hot_folders_enabled);
        assert!(parsed.canary_shield_enabled);
        assert!(!parsed.behavior_shield_enabled);
        assert!(parsed.validate().is_ok());
    }

    #[test]
    fn legacy_config_json_without_fc11_cloud_fields_deserializes_cleanly() {
        // Pre-FC-11 `config.json` (and FC-08 UI payloads) never carry the cloud fields.
        let legacy_json = r#"{
            "offline_mode": false,
            "max_file_size_mb": 256,
            "max_archive_depth": 5,
            "max_archive_extract_mb": 512,
            "heuristic_sensitivity": 2,
            "auto_quarantine_critical": false,
            "realtime_hot_folders_enabled": false,
            "canary_shield_enabled": false,
            "behavior_shield_enabled": true,
            "cloud_endpoint_url": "https://api.studio0808.dev/guard/v1/reputation",
            "update_manifest_url": "https://updates.studio0808.dev/guard/manifest.json"
        }"#;
        let parsed: AppConfig = serde_json::from_str(legacy_json).expect("legacy JSON");
        assert!(!parsed.cloud_query_scripts);
        assert_eq!(parsed.cloud_byok, CloudByokConfig::default());
        assert!(parsed.validate().is_ok());

        // A config without keys serializes without any `*_api_key` members.
        let json = serde_json::to_string(&parsed).expect("serialize");
        assert!(!json.contains("api_key"));
    }

    #[test]
    fn byok_keys_are_masked_redacted_and_restored() {
        let json = r#"{
            "offline_mode": false,
            "max_file_size_mb": 256,
            "max_archive_depth": 5,
            "max_archive_extract_mb": 512,
            "heuristic_sensitivity": 2,
            "auto_quarantine_critical": false,
            "realtime_hot_folders_enabled": false,
            "canary_shield_enabled": false,
            "cloud_endpoint_url": "https://api.studio0808.dev/guard/v1/reputation",
            "update_manifest_url": "https://updates.studio0808.dev/guard/manifest.json",
            "cloud_byok": { "virustotal_api_key": "VT-TOPSECRET-KEY", "malwarebazaar_api_key": "" }
        }"#;
        let cfg: AppConfig = serde_json::from_str(json).expect("config with keys");
        assert_eq!(
            cfg.cloud_byok
                .virustotal_api_key
                .as_ref()
                .map(ApiKey::expose_secret),
            Some("VT-TOPSECRET-KEY")
        );
        // Empty string means "not configured".
        assert!(cfg.cloud_byok.malwarebazaar_api_key.is_none());
        assert!(!format!("{cfg:?}").contains("TOPSECRET"));

        // IPC copy never contains the key material.
        let ipc_copy = cfg.redacted_for_ipc();
        let ipc_json = serde_json::to_string(&ipc_copy).expect("serialize ipc copy");
        assert!(!ipc_json.contains("TOPSECRET"));
        assert!(ipc_json.contains(REDACTED_API_KEY_MARKER));

        // Echoing the redacted copy back keeps the stored key.
        let mut echoed: AppConfig = serde_json::from_str(&ipc_json).expect("echoed config");
        echoed.restore_redacted_secrets(&cfg);
        assert_eq!(echoed, cfg);

        // Malformed keys (header injection) are rejected without echoing the value.
        let bad = json.replace(
            "VT-TOPSECRET-KEY",
            "bad key
X-Injected: 1",
        );
        let err = serde_json::from_str::<AppConfig>(&bad).expect_err("reject bad key");
        assert!(!err.to_string().contains("X-Injected"));
    }

    #[test]
    fn invalid_config_values_are_rejected() {
        let zero_size = AppConfig {
            max_file_size_mb: 0,
            ..AppConfig::default()
        };
        assert!(matches!(
            zero_size.validate(),
            Err(S8Error::InvalidConfig(_))
        ));

        let too_high_sensitivity = AppConfig {
            heuristic_sensitivity: 4,
            ..AppConfig::default()
        };
        assert!(matches!(
            too_high_sensitivity.validate(),
            Err(S8Error::InvalidConfig(_))
        ));

        let zero_sensitivity = AppConfig {
            heuristic_sensitivity: 0,
            ..AppConfig::default()
        };
        assert!(matches!(
            zero_sensitivity.validate(),
            Err(S8Error::InvalidConfig(_))
        ));

        let excessive_depth = AppConfig {
            max_archive_depth: 6,
            ..AppConfig::default()
        };
        assert!(matches!(
            excessive_depth.validate(),
            Err(S8Error::InvalidConfig(_))
        ));

        let excessive_extract = AppConfig {
            max_archive_extract_mb: 513,
            ..AppConfig::default()
        };
        assert!(matches!(
            excessive_extract.validate(),
            Err(S8Error::InvalidConfig(_))
        ));

        let insecure_http_online = AppConfig {
            offline_mode: false,
            cloud_endpoint_url: "http://example.com/reputation".to_string(),
            ..AppConfig::default()
        };
        assert!(matches!(
            insecure_http_online.validate(),
            Err(S8Error::InvalidConfig(_))
        ));

        // When offline_mode is enabled, endpoints are not required.
        let offline_empty_urls = AppConfig {
            offline_mode: true,
            cloud_endpoint_url: String::new(),
            update_manifest_url: String::new(),
            ..AppConfig::default()
        };
        assert!(offline_empty_urls.validate().is_ok());
    }

    #[test]
    fn scan_verdict_json_round_trip() {
        let verdicts = vec![
            ScanVerdict::Clean,
            ScanVerdict::WhitelistedTrustedSigner {
                signer: "Microsoft Windows".to_string(),
            },
            ScanVerdict::WhitelistedCloudKillSwitch,
            ScanVerdict::Malicious {
                threat_name: "Trojan.Test.Synthetic".to_string(),
                severity: ThreatSeverity::Critical,
                source: DetectionSource::YaraRule {
                    rule_name: "synthetic_test_rule".to_string(),
                },
            },
            ScanVerdict::Malicious {
                threat_name: "Heur.PE.Inject".to_string(),
                severity: ThreatSeverity::High,
                source: DetectionSource::Heuristic {
                    score: 85,
                    reasons: vec![
                        "high_entropy_section".to_string(),
                        "rwx_section".to_string(),
                    ],
                },
            },
            ScanVerdict::Suspicious {
                threat_name: "PUA.Generic".to_string(),
                score: 55,
                reasons: vec!["unsigned_packed_binary".to_string()],
            },
            ScanVerdict::SkippedTooLarge {
                size_bytes: 300 * 1024 * 1024,
            },
            ScanVerdict::SkippedLocked,
            ScanVerdict::SkippedReparsePoint,
            ScanVerdict::Error {
                message: "permission denied".to_string(),
            },
        ];

        for verdict in verdicts {
            let encoded = serde_json::to_string(&verdict).expect("serialize ScanVerdict");
            let decoded: ScanVerdict =
                serde_json::from_str(&encoded).expect("deserialize ScanVerdict");
            assert_eq!(verdict, decoded);
        }
    }

    #[test]
    fn ipc_request_response_event_ndjson_round_trip() {
        let job_id = Uuid::new_v4();
        let entry_id = Uuid::new_v4();
        let now = Utc::now();

        let requests = vec![
            IpcRequest::GetStatus,
            IpcRequest::StartScan {
                paths: vec![PathBuf::from("C:\\Users\\Public\\Downloads")],
                scan_type: ScanType::Quick,
            },
            IpcRequest::CancelScan { job_id },
            IpcRequest::ListQuarantine,
            IpcRequest::QuarantineFile {
                path: PathBuf::from("C:\\temp\\sample.bin"),
                threat_name: "Test.Sample".to_string(),
            },
            IpcRequest::RestoreQuarantine { id: entry_id },
            IpcRequest::DeleteQuarantine { id: entry_id },
            IpcRequest::CheckAndApplyUpdates,
            IpcRequest::GetConfig,
            IpcRequest::UpdateConfig {
                config: AppConfig::default(),
            },
        ];

        for req in requests {
            let line = req.to_ndjson_line().expect("encode IpcRequest");
            assert!(line.ends_with('\n'));
            let decoded = IpcRequest::from_ndjson_line(&line).expect("decode IpcRequest");
            assert_eq!(req, decoded);
        }

        let response = IpcResponse::Quarantined {
            entry: QuarantineEntry {
                id: entry_id,
                original_path: PathBuf::from("C:\\temp\\sample.bin"),
                sha256: "a".repeat(64),
                threat_name: "Test.Sample".to_string(),
                quarantined_at: now,
                original_size_bytes: 4096,
            },
        };
        let resp_line = response.to_ndjson_line().expect("encode IpcResponse");
        let resp_decoded = IpcResponse::from_ndjson_line(&resp_line).expect("decode IpcResponse");
        assert_eq!(response, resp_decoded);

        let events = vec![
            IpcEvent::ScanProgress {
                job_id,
                scanned_files: 42,
                threats_found: 1,
                current_path: PathBuf::from("C:\\Windows\\notepad.exe"),
            },
            IpcEvent::ThreatDetected {
                job_id: Some(job_id),
                report: FileScanReport {
                    path: PathBuf::from("C:\\temp\\bad.bin"),
                    size_bytes: 68,
                    sha256: Some("b".repeat(64)),
                    duration_ms: 3,
                    verdict: ScanVerdict::Malicious {
                        threat_name: "Test.Malware".to_string(),
                        severity: ThreatSeverity::High,
                        source: DetectionSource::HashExact,
                    },
                },
            },
            IpcEvent::ScanCompleted {
                summary: ScanSummary {
                    job_id,
                    scan_type: ScanType::Quick,
                    scanned_files: 100,
                    threats_found: 1,
                    suspicious_found: 0,
                    skipped_files: 2,
                    errors: 0,
                    duration_ms: 1200,
                    cancelled: false,
                    completed_at: now,
                },
            },
            IpcEvent::ShieldAlert {
                shield_type: "canary".to_string(),
                path: PathBuf::from("C:\\Users\\Public\\Documents\\canary.docx"),
                pid: Some(4242),
                action_taken: "suspended_process".to_string(),
            },
            IpcEvent::UpdateStatus {
                in_progress: false,
                current_db_version: 2026120401,
                latest_db_version: Some(2026120402),
                message: "update available".to_string(),
            },
        ];

        for ev in events {
            let line = ev.to_ndjson_line().expect("encode IpcEvent");
            assert!(line.ends_with('\n'));
            let decoded = IpcEvent::from_ndjson_line(&line).expect("decode IpcEvent");
            assert_eq!(ev, decoded);
        }
    }

    #[test]
    fn ipc_rejects_payloads_exceeding_one_megabyte() {
        let oversized = "x".repeat(MAX_IPC_MESSAGE_BYTES + 1);

        let req_err = IpcRequest::from_ndjson_line(&oversized).expect_err("must reject >1MB");
        assert!(
            matches!(req_err, S8Error::Ipc(ref msg) if msg == IPC_PAYLOAD_LIMIT_ERROR),
            "unexpected error: {req_err:?}"
        );

        let resp_err = IpcResponse::from_ndjson_line(&oversized).expect_err("must reject >1MB");
        assert!(
            matches!(resp_err, S8Error::Ipc(ref msg) if msg == IPC_PAYLOAD_LIMIT_ERROR),
            "unexpected error: {resp_err:?}"
        );

        let event_err = IpcEvent::from_ndjson_line(&oversized).expect_err("must reject >1MB");
        assert!(
            matches!(event_err, S8Error::Ipc(ref msg) if msg == IPC_PAYLOAD_LIMIT_ERROR),
            "unexpected error: {event_err:?}"
        );

        // Encoding an oversized message must also fail safely.
        let huge_request = IpcRequest::QuarantineFile {
            path: PathBuf::from("C:\\temp\\file.bin"),
            threat_name: "A".repeat(MAX_IPC_MESSAGE_BYTES),
        };
        let encode_err = huge_request
            .to_ndjson_line()
            .expect_err("encoding >1MB must fail");
        assert!(
            matches!(encode_err, S8Error::Ipc(ref msg) if msg == IPC_PAYLOAD_LIMIT_ERROR),
            "unexpected error: {encode_err:?}"
        );
    }
}
