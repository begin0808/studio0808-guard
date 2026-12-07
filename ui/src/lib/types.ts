// SPDX-License-Identifier: MPL-2.0
// TypeScript mirrors of the serde JSON wire format of `s8guard-types`
// (externally tagged enums: unit variants are strings, data variants are
// single-key objects). Kept in sync with crates/s8guard-types/src/*.rs.

export type ScanType = "Quick" | "Full" | "Custom";
export type ThreatSeverity = "Low" | "Medium" | "High" | "Critical";

export type DetectionSource =
  | "HashExact"
  | { YaraRule: { rule_name: string } }
  | { Heuristic: { score: number; reasons: string[] } }
  | "CloudReputation"
  | "CanaryRansomwareTrap"
  | "BehavioralEtw";

export type ScanVerdict =
  | "Clean"
  | { WhitelistedTrustedSigner: { signer: string } }
  | "WhitelistedCloudKillSwitch"
  | { Malicious: { threat_name: string; severity: ThreatSeverity; source: DetectionSource } }
  | { Suspicious: { threat_name: string; score: number; reasons: string[] } }
  | { SkippedTooLarge: { size_bytes: number } }
  | "SkippedLocked"
  | "SkippedReparsePoint"
  | { Error: { message: string } };

export interface FileScanReport {
  path: string;
  size_bytes: number;
  sha256: string | null;
  duration_ms: number;
  verdict: ScanVerdict;
}

export interface ScanSummary {
  job_id: string;
  scan_type: ScanType;
  scanned_files: number;
  threats_found: number;
  suspicious_found: number;
  skipped_files: number;
  errors: number;
  duration_ms: number;
  cancelled: boolean;
  completed_at: string;
}

export interface QuarantineEntry {
  id: string;
  original_path: string;
  sha256: string;
  threat_name: string;
  quarantined_at: string;
  original_size_bytes: number;
}

export interface DaemonStatus {
  version: string;
  db_version: number;
  offline_mode: boolean;
  active_scan_jobs: number;
  realtime_shield_active: boolean;
  canary_shield_active: boolean;
  usb_shield_active?: boolean;
  host_on_battery?: boolean;
  host_fullscreen_busy?: boolean;
  realtime_paused_until?: string | null;
  last_scheduled_scan_at?: string | null;
  uptime_seconds: number;
}

export interface MemoryScanFinding {
  pid: number;
  process_name: string;
  image_path: string | null;
  region_base: number;
  region_size: number;
  threat_name: string;
  severity: ThreatSeverity;
  rule_name: string;
}

export interface MemoryScanSummary {
  scanned_processes: number;
  skipped_processes: number;
  scanned_regions: number;
  scanned_bytes: number;
  duration_ms: number;
  findings: MemoryScanFinding[];
}

export interface AppUpdateDownloadOutcome {
  version: string;
  installerPath: string;
  sha256: string;
  sizeBytes: number;
}

export interface AppConfig {
  offline_mode: boolean;
  max_file_size_mb: number;
  max_archive_depth: number;
  max_archive_extract_mb: number;
  heuristic_sensitivity: number;
  auto_quarantine_critical: boolean;
  realtime_hot_folders_enabled: boolean;
  canary_shield_enabled: boolean;
  usb_shield_enabled?: boolean;
  clipboard_guard_enabled?: boolean;
  excluded_paths?: string[];
  custom_canary_paths?: string[];
  scheduled_scan_enabled?: boolean;
  scheduled_scan_interval_days?: number;
  scheduled_scan_hour?: number;
  pause_scheduled_on_battery?: boolean;
  dnd_fullscreen_enabled?: boolean;
  quarantine_max_days?: number;
  quarantine_max_size_mb?: number;
  cloud_endpoint_url: string;
  update_manifest_url: string;
}

/** Hard bounds mirrored from s8guard-types/src/config.rs. */
export const CONFIG_LIMITS = {
  maxFileSizeMb: 4096,
  maxArchiveDepth: 5,
  maxArchiveExtractMb: 512,
  maxExcludedPaths: 64,
  maxCustomCanaryPaths: 32,
  maxQuarantineDays: 3650,
  maxQuarantineSizeMb: 65536,
} as const;

export type IpcEvent =
  | {
      ScanProgress: {
        job_id: string;
        scanned_files: number;
        threats_found: number;
        current_path: string;
      };
    }
  | { ThreatDetected: { job_id: string | null; report: FileScanReport } }
  | { ScanCompleted: { summary: ScanSummary } }
  | { ShieldAlert: { shield_type: string; path: string; pid: number | null; action_taken: string } }
  | {
      UpdateStatus: {
        in_progress: boolean;
        current_db_version: number;
        latest_db_version: number | null;
        message: string;
      };
    };

export interface ConnectionState {
  connected: boolean;
  endpoint: string;
}

export interface UpdateOutcome {
  updated: boolean;
  currentDbVersion: number;
  message: string;
}

export interface AppUpdateOutcome {
  currentVersion: string;
  latestVersion: string;
  updateAvailable: boolean;
  releaseUrl: string;
}

export interface FrozenProcessInfo {
  pid: number;
  image_name: string;
  image_path: string;
  canary_path: string;
  frozen_at: string;
}

export interface FrozenDispositionOutcome {
  pid: number;
  action: string;
  quarantined: boolean;
}

export interface StartupAuditItem {
  source: string;
  name: string;
  command: string;
  resolved_path: string | null;
  suspicious_reason: string | null;
  scan_verdict: ScanVerdict | null;
}

export interface NetworkConnectionItem {
  pid: number;
  process_name: string;
  image_path: string | null;
  local_addr: string;
  local_port: number;
  remote_addr: string;
  remote_port: number;
  state: string;
  risk_level: "malicious" | "suspicious" | "safe" | string;
  risk_reason: string | null;
}

export interface NetworkAuditSummary {
  total_connections: number;
  flagged_count: number;
  c2_intel_count: number;
  domain_intel_count?: number;
  c2_intel_updated_at: string | null;
  duration_ms: number;
  connections: NetworkConnectionItem[];
}

export interface ProcessMasqueradeItem {
  pid: number;
  process_name: string;
  image_path: string | null;
  expected_location: string;
  signer_status: string;
  risk_level: "malicious" | "suspicious" | string;
  reason_zh: string;
  reason_en: string;
}

export interface ProcessAuditSummary {
  total_processes: number;
  verified_system_processes: number;
  skipped_protected: number;
  flagged_count: number;
  duration_ms: number;
  findings: ProcessMasqueradeItem[];
}

export interface HostsEntryItem {
  line_number: number;
  ip: string;
  hostname: string;
  risk_level: "malicious" | "suspicious" | "safe" | string;
  reason_zh: string | null;
  reason_en: string | null;
}

export interface HostsAuditSummary {
  hosts_path: string;
  total_entries: number;
  flagged_count: number;
  dns_servers: string[];
  suspicious_dns_servers: string[];
  domain_intel_count: number;
  duration_ms: number;
  entries: HostsEntryItem[];
}

export interface SecurityPostureCheck {
  id: string;
  status: "pass" | "warn" | "fail" | string;
  score: number;
  max_score: number;
  detail_zh: string;
  detail_en: string;
  remediation_zh: string | null;
  remediation_en: string | null;
  fixable?: boolean;
}

export interface PostureFixOutcome {
  checkId: string;
  messageZh: string;
  messageEn: string;
}

export interface UsbRescueSummary {
  drive_root: string;
  unhidden_folders: number;
  unhidden_files: number;
  quarantined_lures: number;
  detected_lures?: number;
  failed_lures?: number;
  failed_lure_paths?: string[];
  skipped_system: number;
  duration_ms: number;
  rescued_names: string[];
}

export interface ClipboardInspectionResult {
  threat_detected: boolean;
  threat_type: string | null;
  risk_level: "malicious" | "suspicious" | "safe" | string;
  reason_zh: string | null;
  reason_en: string | null;
  snippet_preview: string | null;
}

export interface FileAuthenticityReport {
  path: string;
  file_name: string;
  size_bytes: number;
  sha256: string;
  signer_status: "trusted_os" | "trusted_third_party" | "unsigned" | "invalid" | "unknown" | string;
  signer_subject: string | null;
  scan_verdict: ScanVerdict;
  duration_ms: number;
}

export interface SafeCleanupCategory {
  id: string;
  label_zh: string;
  label_en: string;
  file_count: number;
  total_bytes: number;
  skipped_locked: number;
}

export interface SafeCleanupSummary {
  executed: boolean;
  total_files: number;
  total_bytes: number;
  skipped_locked: number;
  duration_ms: number;
  categories: SafeCleanupCategory[];
}

export interface SecurityPostureReport {
  score: number;
  grade: string;
  checked_at: string;
  checks: SecurityPostureCheck[];
}

export interface QuarantinePruneOutcome {
  removedCount: number;
  reclaimedBytes: number;
}

export interface LaunchInfo {
  executable: string | null;
  searched: string[];
  logFile: string | null;
}

export interface LaunchOutcome {
  pid: number;
  executable: string;
  logFile: string | null;
}

export type UiErrorKind = "DaemonUnavailable" | "Daemon" | "Protocol" | "InvalidInput" | "Launch";

export interface UiError {
  kind: UiErrorKind;
  message: string;
}
